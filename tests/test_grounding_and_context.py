"""Tests for rk_context.py (surgical AST slicing & cost reduction) and rk_ground.py (anti-hallucination)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from tests._kernel_helpers import REPO_ROOT, SCRIPTS_DIR, run_py

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import rk_context  # type: ignore[import-not-found]
import rk_ground  # type: ignore[import-not-found]
import rk_mcp  # type: ignore[import-not-found]


def _make_sample_project(ws: Path) -> None:
    (ws / ".rk").mkdir(parents=True, exist_ok=True)
    (ws / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["requests>=2.31"]\n',
        encoding="utf-8",
    )
    (ws / "package.json").write_text(
        '{"name": "demo-web", "dependencies": {"zod": "^3.0.0"}}\n',
        encoding="utf-8",
    )
    (ws / "pkg").mkdir(parents=True, exist_ok=True)
    (ws / "pkg" / "__init__.py").write_text(
        "from .math_ops import add_numbers\n\n__all__ = ['add_numbers']\n",
        encoding="utf-8",
    )
    (ws / "pkg" / "math_ops.py").write_text(
        "\n".join(
            [
                "from __future__ import annotations",
                "",
                "DEFAULT_SCALE = 2",
                "",
                "",
                "class Calculator:",
                "    def multiply(self, a: int, b: int) -> int:",
                "        return a * b",
                "",
                "",
                "def add_numbers(x: int, y: int = 1, *, scale: int = DEFAULT_SCALE) -> int:",
                "    return (x + y) * scale",
                "",
                "",
                "def flex_fn(**kwargs: object) -> dict[str, object]:",
                "    return dict(kwargs)",
                "",
                "",
                "# filler padding lines to make whole-file read noticeably larger than slice",
                *[f"def helper_{i}(val: int) -> int:\n    return val + {i}\n" for i in range(40)],
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (ws / "cli_tool.py").write_text(
        "\n".join(
            [
                "import argparse",
                "from pkg.math_ops import Calculator, add_numbers",
                "",
                "def main() -> int:",
                "    p = argparse.ArgumentParser()",
                "    p.add_argument('--workspace', default='.')",
                "    p.add_argument('--brief', action='store_true')",
                "    _ = Calculator().multiply(2, 3)",
                "    _ = add_numbers(4, scale=2)",
                "    return 0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (ws / "web").mkdir(parents=True, exist_ok=True)
    (ws / "web" / "utils.ts").write_text("export function ping(): string { return 'pong'; }\n", encoding="utf-8")
    (ws / "web" / "app.ts").write_text(
        "import { ping } from './utils';\nexport const run = () => ping();\n",
        encoding="utf-8",
    )
    (ws / "engine.rs").write_text(
        "pub struct Engine { ticks: u64 }\npub fn step(e: &mut Engine) { e.ticks += 1; }\n",
        encoding="utf-8",
    )


def test_skill_redesign_budget_and_registration() -> None:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    import rk_gate  # type: ignore[import-not-found]

    import install  # type: ignore[import-not-found]

    skill_bytes = (REPO_ROOT / ".agents" / "skills" / "reliability-kernel" / "SKILL.md").stat().st_size
    agents_bytes = (REPO_ROOT / "AGENTS.md").stat().st_size
    core_bytes = (REPO_ROOT / ".agents" / "rules" / "rk-core.md").stat().st_size
    compact_bytes = (REPO_ROOT / ".agents" / "skills" / "reliability-kernel" / "references" / "compact-profile.md").stat().st_size

    # Redesigned skill cuts >50% vs legacy 4,737 B SKILL.md and keeps always-on contract <= 1,200 B
    assert skill_bytes <= 2_200, f"SKILL.md too large: {skill_bytes} B"
    assert agents_bytes + core_bytes <= 1_200, f"Always-on contract too large: {agents_bytes + core_bytes} B"
    assert compact_bytes <= 750
    assert {"rk_context.py", "rk_ground.py"} <= set(install._RK_MARKERS)
    assert {"rk_context.py", "rk_ground.py"} <= set(rk_gate._SAFE_KERNEL_CLI_SCRIPTS)


def test_rk_context_index_map_slice_symbol_deps_and_cache(tmp_path: Path) -> None:
    _make_sample_project(tmp_path)

    # 1. Indexer extracts Python AST signatures, CLI flags, TS symbols, Rust symbols, and cache reuses unchanged files
    idx1 = rk_context.build_index(tmp_path, force=True)
    assert idx1["file_count"] >= 5
    assert "--workspace" in idx1["files"]["cli_tool.py"]["cli_flags"]
    assert "--brief" in idx1["files"]["cli_tool.py"]["cli_flags"]
    idx2 = rk_context.build_index(tmp_path, force=False)
    assert idx2["reindexed"] == 0
    assert idx2["cache_hits"] == idx1["file_count"]

    # 2. Budgeted repo map ranks matching symbol/file & cuts token size significantly
    rmap = rk_context.repo_map(tmp_path, query="add_numbers calculator", budget_tokens=400)
    assert rmap["status"] == "PASS"
    assert "pkg/math_ops.py" in rmap["outline"]
    assert rmap["est_tokens_map"] <= 450
    assert rmap["token_reduction_pct"] >= 40.0

    # 3. Surgical slice by symbol extracts exact line span and saves >= 70% vs full file
    sl = rk_context.slice_targets(tmp_path, ["pkg/math_ops.py:add_numbers"])
    assert sl["status"] == "PASS"
    assert sl["token_reduction_pct"] >= 70.0
    content = sl["slices"][0]["content"]
    assert "def add_numbers(" in content
    assert "helper_39" not in content

    # 4. Real-repo benchmark on rk_gate.py saves >= 80% tokens vs reading whole file
    real_sl = rk_context.slice_targets(
        REPO_ROOT, [".agents/skills/reliability-kernel/scripts/rk_gate.py:_strip_git_commit_msg"]
    )
    assert real_sl["status"] == "PASS"
    assert real_sl["token_reduction_pct"] >= 85.0

    # 5. Symbol lookup (exact + close fuzzy hint) and deps extraction
    sym_ok = rk_context.find_symbol(tmp_path, "Calculator.multiply")
    assert sym_ok["status"] == "PASS" and sym_ok["matches"][0]["path"] == "pkg/math_ops.py"
    sym_miss = rk_context.find_symbol(tmp_path, "add_numbrs")
    assert sym_miss["status"] == "FAIL" and "add_numbers" in sym_miss["did_you_mean"]

    deps = rk_context.list_deps(tmp_path)
    assert "requests" in deps["python_deps"]
    assert "zod" in deps["node_deps"]
    assert "cli_tool" in deps["local_modules"]

    # 6. Secret files & path traversal rejected
    (tmp_path / ".env").write_text("SECRET=123\n", encoding="utf-8")
    sec_sl = rk_context.slice_targets(tmp_path, [".env:L1-L2", "../outside.py:L1"])
    assert sec_sl["status"] == "FAIL" and len(sec_sl["errors"]) == 2


def test_rk_ground_catches_hallucinations_with_hints_and_allows_valid_code(tmp_path: Path) -> None:
    _make_sample_project(tmp_path)

    # Clean project passes with 0 hallucinations
    ok_res = rk_ground.check_code(tmp_path, strict_deps=True)
    assert ok_res["status"] == "PASS", ok_res
    assert ok_res["hallucination_count"] == 0

    # Valid **kwargs call does not false-positive
    (tmp_path / "good_call.py").write_text(
        "import requests\nfrom pkg.math_ops import flex_fn\nx = flex_fn(arbitrary=1, flag=True)\n",
        encoding="utf-8",
    )
    assert rk_ground.check_code(tmp_path, files=["good_call.py"], strict_deps=True)["status"] == "PASS"

    # Inject every hallucination family cleanly
    bad_cases: list[tuple[str, str, str]] = [
        ("bad_pkg.py", "import nonexistent_magic_pkg_999\n", "HALLUCINATED_PACKAGE"),
        ("bad_rel.py", "from pkg import does_not_exist\n", "HALLUCINATED_FROM_IMPORT"),
        ("bad_member.py", "import pkg.math_ops as m\ny = m.add_numbrs(1, 2)\n", "HALLUCINATED_MEMBER"),
        ("bad_kwarg.py", "from pkg.math_ops import add_numbers\nadd_numbers(1, fake_opt=3)\n", "HALLUCINATED_KWARG"),
        ("bad_syntax.py", "def broken(:\n    pass\n", "HALLUCINATED_SYNTAX"),
        ("web/bad_imp.ts", "import { x } from './ghost_module';\n", "HALLUCINATED_IMPORT"),
    ]
    for rel, code, expected_kind in bad_cases:
        p = tmp_path / rel
        p.write_text(code, encoding="utf-8")
        res = rk_ground.check_code(tmp_path, files=[rel], strict_deps=True)
        assert res["status"] == "FAIL", f"Missed {expected_kind} in {rel}"
        assert any(h["kind"] == expected_kind for h in res["hallucinations"]), res


def test_rk_ground_claims_and_cli_flags(tmp_path: Path) -> None:
    _make_sample_project(tmp_path)

    # Valid citations + verified receipt PASS
    (tmp_path / ".rk" / "last_verify.json").write_text(
        json.dumps({"passed": True, "domain": "code"}) + "\n", encoding="utf-8"
    )
    good_claim = (
        "Updated `pkg/math_ops.py:L10-L15` (`Calculator.multiply`), checked `cli_tool.py --brief`, "
        "and all tests passed."
    )
    res_ok = rk_ground.check_claim(tmp_path, good_claim, require_receipt=True)
    assert res_ok["status"] == "PASS", res_ok

    # Out-of-bounds line range, nonexistent file, bad Class.method, bad CLI flag, missing receipt -> FAIL
    (tmp_path / ".rk" / "last_verify.json").unlink()
    bad_claim = (
        "Fixed `src/imaginary_file.py:L1-L5`, `pkg/math_ops.py:L900-L920`, "
        "`Calculator.divide`, ran `cli_tool.py --invented-flag`, and 10 tests passed."
    )
    res_bad = rk_ground.check_claim(tmp_path, bad_claim, require_receipt=True)
    assert res_bad["status"] == "FAIL"
    kinds = {h["kind"] for h in res_bad["hallucinations"]}
    assert {
        "HALLUCINATED_FILE",
        "HALLUCINATED_LINE_RANGE",
        "HALLUCINATED_SYMBOL",
        "HALLUCINATED_CLI_FLAG",
        "UNVERIFIED_CLAIM",
    } <= kinds

    cli_ok = rk_ground.check_cli(tmp_path, "python cli_tool.py --workspace . --brief")
    assert cli_ok["status"] == "PASS"
    cli_bad = rk_ground.check_cli(tmp_path, "python cli_tool.py --brieeef")
    assert cli_bad["status"] == "FAIL"
    assert "--brief" in cli_bad["hallucinations"][0]["did_you_mean"]


def test_rk_mcp_exposes_context_and_ground_tools(tmp_path: Path) -> None:
    _make_sample_project(tmp_path)
    tools_resp = rk_mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, tmp_path)
    assert tools_resp is not None
    names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"rk_preflight", "rk_verify", "rk_state", "rk_context", "rk_ground"} == names

    slice_resp = rk_mcp.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "rk_context", "arguments": {"action": "slice", "specs": ["pkg/math_ops.py:Calculator.multiply"]}},
        },
        tmp_path,
    )
    assert slice_resp is not None and not slice_resp["result"]["isError"]
    payload = json.loads(slice_resp["result"]["content"][0]["text"])
    assert payload["token_reduction_pct"] > 50.0

    ground_resp = rk_mcp.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "rk_ground", "arguments": {"action": "check_cli", "command": "python cli_tool.py --bogus"}},
        },
        tmp_path,
    )
    assert ground_resp is not None and ground_resp["result"]["isError"]
    g_payload = json.loads(ground_resp["result"]["content"][0]["text"])
    assert g_payload["status"] == "FAIL"


@pytest.mark.parametrize(
    ("rel", "snippet", "expected_kind"),
    [
        ("v_pkg.py", "import imaginary_ai_lib_404\n", "HALLUCINATED_PACKAGE"),
        ("v_from.py", "from pkg.math_ops import missing_symbol\n", "HALLUCINATED_FROM_IMPORT"),
        ("v_mem.py", "import pkg.math_ops as mo\nx = mo.wrong_attr\n", "HALLUCINATED_MEMBER"),
        ("v_kw.py", "from pkg.math_ops import add_numbers\nadd_numbers(1, bad_kw=2)\n", "HALLUCINATED_KWARG"),
        ("web/v_js.ts", "import { x } from './nope_file';\n", "HALLUCINATED_IMPORT"),
    ],
)
def test_rk_ground_parametrized_hallucination_matrix(
    tmp_path: Path, rel: str, snippet: str, expected_kind: str
) -> None:
    _make_sample_project(tmp_path)
    p = tmp_path / rel
    p.write_text(snippet, encoding="utf-8")
    res = rk_ground.check_code(tmp_path, files=[rel], strict_deps=True)
    assert res["status"] == "FAIL"
    assert any(h["kind"] == expected_kind for h in res["hallucinations"]), res


@pytest.mark.parametrize(
    ("rel", "snippet"),
    [
        ("ok_try.py", "try:\n    import imaginary_optional_accel\nexcept ImportError:\n    pass\n"),
        ("ok_std.py", "import json\nimport pathlib\nfrom pkg.math_ops import add_numbers\nadd_numbers(1, 2, scale=3)\n"),
        ("ok_kw.py", "from pkg.math_ops import flex_fn\nflex_fn(custom_a=1, custom_b=2)\n"),
        ("web/ok_ts.ts", "import { ping } from './utils';\nexport const out = ping();\n"),
    ],
)
def test_rk_ground_parametrized_valid_matrix(
    tmp_path: Path, rel: str, snippet: str
) -> None:
    _make_sample_project(tmp_path)
    p = tmp_path / rel
    p.write_text(snippet, encoding="utf-8")
    res = rk_ground.check_code(tmp_path, files=[rel], strict_deps=True)
    assert res["status"] == "PASS", res


def test_rk_ground_regression_filenames_dirs_and_hook_integration(tmp_path: Path) -> None:
    import importlib
    import sys

    from tests._kernel_helpers import SCRIPTS_DIR

    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    rk_gate = importlib.import_module("rk_gate")
    rk_verify = importlib.import_module("rk_verify")

    _make_sample_project(tmp_path)

    # 1. Bare backtick filenames (valid vs phantom) must never misparse `.py` as module attribute
    ok_claim = rk_ground.check_claim(
        tmp_path,
        "Updated `pkg/math_ops.py`, `math_ops.py`, and `pkg/math_ops.py:add_numbers`.",
    )
    assert ok_claim["status"] == "PASS", ok_claim
    assert ok_claim["hallucination_count"] == 0

    bad_claim = rk_ground.check_claim(
        tmp_path,
        "Updated `pkg/math_ops.py`, `ghost_module.py`, and `pkg/math_ops.py:phantom_fn`.",
    )
    assert bad_claim["status"] == "FAIL", bad_claim
    kinds = {h["kind"] for h in bad_claim["hallucinations"]}
    assert {"HALLUCINATED_FILE", "HALLUCINATED_SYMBOL"} <= kinds

    # 2. Directory targets ('.', 'pkg') expand to indexed code files
    assert rk_ground.check_code(tmp_path, ["."])["status"] == "PASS"
    assert rk_ground.check_code(tmp_path, ["pkg"])["status"] == "PASS"

    # 3. PostTool reflex catches hallucinated import automatically into pending_alert.json
    (tmp_path / "bad_edit.py").write_text("from pkg.math_ops import phantom_fn\n", encoding="utf-8")
    rk_gate.evaluate_post_tool(
        "antigravity",
        {"toolCall": {"name": "write_file", "args": {"Path": "bad_edit.py"}}},
        tmp_path,
    )
    pre_msg = rk_gate.evaluate_pre_invocation(tmp_path)
    assert "[RK-GROUND] Grounding defect in bad_edit.py" in pre_msg
    (tmp_path / "bad_edit.py").unlink()

    # 4. verify_code runs automatic grounding_check and catches wrong kwargs in untested helper
    (tmp_path / "helper_call.py").write_text(
        "from pkg.math_ops import add_numbers\n\ndef compute() -> int:\n    return add_numbers(1, 2, wrong_kw=9)\n",
        encoding="utf-8",
    )
    v_res = rk_verify.verify_code(tmp_path, ".")
    assert v_res["passed"] is False
    g_checks = [c for c in v_res["checks"] if c.get("cmd") == "grounding_check"]
    assert g_checks and g_checks[0]["passed"] is False


def test_rk_ground_resolves_agent_skill_scripts_and_blocks_fake_agent_files(tmp_path: Path) -> None:
    _make_sample_project(tmp_path)
    sk_dir = tmp_path / ".agents" / "skills" / "demo" / "scripts"
    sk_dir.mkdir(parents=True)
    (sk_dir / "rk_demo.py").write_text("def real_entry() -> int:\n    return 1\n", encoding="utf-8")

    ok_res = rk_ground.check_claim(
        tmp_path,
        "Audited `rk_demo.py`, `rk_demo.py:real_entry`, and `rk_demo.py:L1-L2`.",
    )
    assert ok_res["status"] == "PASS", ok_res
    assert ok_res["hallucination_count"] == 0

    bad_sym = rk_ground.check_claim(tmp_path, "Called `rk_demo.py:fake_entry`.")
    assert bad_sym["status"] == "FAIL"
    assert any(h["kind"] == "HALLUCINATED_SYMBOL" for h in bad_sym["hallucinations"])

    bad_rng = rk_ground.check_claim(tmp_path, "See `rk_demo.py:L1-L99`.")
    assert bad_rng["status"] == "FAIL"
    assert any(h["kind"] == "HALLUCINATED_LINE_RANGE" for h in bad_rng["hallucinations"])

    bad_path = rk_ground.check_claim(tmp_path, "Missing `.agents/mcp_config.json`.")
    assert bad_path["status"] == "FAIL"
    assert any(h["kind"] == "HALLUCINATED_FILE" for h in bad_path["hallucinations"])


def test_v2_html_dom_grounding_changed_slicer_telemetry_and_stale_receipt(tmp_path: Path) -> None:
    import subprocess
    import time

    _make_sample_project(tmp_path)

    # 1. HTML <-> JS DOM cross-grounding + CSS brace balance + fuzzy suggestion
    bad_html = tmp_path / "web" / "page.html"
    bad_html.write_text(
        "<!DOCTYPE html><html><head><style>body { color: #fff; </style><title>Test</title></head>"
        "<body><button id='checkout-btn'>Buy</button>"
        "<script>document.getElementById('checkot-btn').click();</script></body></html>",
        encoding="utf-8",
    )
    res_bad = rk_ground.check_code(tmp_path, files=["web/page.html"])
    assert res_bad["status"] == "FAIL"
    kinds = {h["kind"] for h in res_bad["hallucinations"]}
    assert {"HALLUCINATED_SYNTAX", "HALLUCINATED_DOM_ID"} <= kinds
    dom_h = [h for h in res_bad["hallucinations"] if h["kind"] == "HALLUCINATED_DOM_ID"][0]
    assert "checkout-btn" in dom_h["did_you_mean"]

    bad_html.write_text(
        "<!DOCTYPE html><html><head><style>body { color: #fff; }</style><title>Test</title></head>"
        "<body><button id='checkout-btn'>Buy</button>"
        "<script>document.getElementById('checkout-btn').click();</script></body></html>",
        encoding="utf-8",
    )
    assert rk_ground.check_code(tmp_path, files=["web/page.html"])["status"] == "PASS"

    # 2. Cost telemetry recorded on slice/map + --changed slices git-modified symbol only
    sl_cost = rk_context.slice_targets(tmp_path, ["pkg/math_ops.py:add_numbers"])
    assert sl_cost["status"] == "PASS"
    assert (tmp_path / ".rk" / "cost_telemetry.json").is_file()
    telem = json.loads((tmp_path / ".rk" / "cost_telemetry.json").read_text(encoding="utf-8"))
    assert telem["calls"] >= 1 and telem["full_tokens"] >= 0

    subprocess.run(["git", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    math_p = tmp_path / "pkg" / "math_ops.py"
    math_p.write_text(
        math_p.read_text(encoding="utf-8").replace("return (x + y) * scale", "return (x + y + 0) * scale"),
        encoding="utf-8",
    )
    chg = rk_context.changed_context(tmp_path)
    assert chg["changed_files"] == 1
    assert any("add_numbers" in str(sp) for sp in chg["specs"])

    # 3. Expanded _PASS_CLAIM_RX catches unbacked UI overflow claims & stale verify receipts
    stale_ts = time.time() - 120.0
    (tmp_path / ".rk" / "last_verify.json").write_text(
        json.dumps({"domain": "ui", "passed": True, "ts_epoch": stale_ts}),
        encoding="utf-8",
    )
    stale_res = rk_ground.check_claim(
        tmp_path,
        "Built landing page — verified responsive at 390px with no horizontal overflow.",
        require_receipt=True,
    )
    assert stale_res["status"] == "FAIL"
    assert any(h["ref"] == "stale_verify_receipt" for h in stale_res["hallucinations"])

    (tmp_path / ".rk" / "last_verify.json").write_text(
        json.dumps({"domain": "ui", "passed": True, "ts_epoch": time.time() + 10.0}),
        encoding="utf-8",
    )
    fresh_res = rk_ground.check_claim(
        tmp_path,
        "Built landing page — verified responsive with no horizontal overflow.",
        require_receipt=True,
    )
    assert fresh_res["status"] == "PASS"


def test_ground_js_ts_named_exports_go_and_rust(tmp_path: Path) -> None:
    # 1. TypeScript named imports against real exports
    ts_ws = tmp_path / "ts_ws"
    ts_ws.mkdir()
    (ts_ws / "math.ts").write_text(
        "export function computeTotal(x: number): number { return x * 2; }\n"
        "export const TAX_RATE = 0.2;\n",
        encoding="utf-8",
    )
    (ts_ws / "app.ts").write_text(
        "import { computeTotal, bogusHelper } from './math';\n"
        "export const v = computeTotal(10) + bogusHelper();\n",
        encoding="utf-8",
    )
    ts_res = rk_ground.check_code(ts_ws, files=["app.ts"])
    assert ts_res["status"] == "FAIL"
    assert any(
        h["kind"] == "HALLUCINATED_SYMBOL" and "bogusHelper" in h["message"]
        for h in ts_res["hallucinations"]
    )
    assert not any("computeTotal" in h["message"] for h in ts_res["hallucinations"])

    # 2. Go local module package imports
    go_ws = tmp_path / "go_ws"
    (go_ws / "pkg" / "calc").mkdir(parents=True)
    (go_ws / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
    (go_ws / "pkg" / "calc" / "calc.go").write_text("package calc\nfunc Add(a, b int) int { return a + b }\n", encoding="utf-8")
    (go_ws / "main.go").write_text(
        'package main\nimport (\n\t"fmt"\n\t"example.com/demo/pkg/calc"\n\t"example.com/demo/pkg/ghost"\n)\nfunc main() { fmt.Println(calc.Add(1, 2)) }\n',
        encoding="utf-8",
    )
    go_res = rk_ground.check_code(go_ws, files=["main.go"])
    assert go_res["status"] == "FAIL"
    assert len(go_res["hallucinations"]) == 1
    assert "pkg/ghost" in go_res["hallucinations"][0]["message"]

    # 3. Rust mod declaration + use crate:: symbol check
    rs_ws = tmp_path / "rs_ws"
    (rs_ws / "src").mkdir(parents=True)
    (rs_ws / "src" / "math.rs").write_text("pub fn add(a: i32, b: i32) -> i32 { a + b }\n", encoding="utf-8")
    (rs_ws / "src" / "lib.rs").write_text(
        "mod math;\nmod missing_mod;\nuse crate::math::add;\nuse crate::math::nonexistent;\n",
        encoding="utf-8",
    )
    rs_res = rk_ground.check_code(rs_ws, files=["src/lib.rs"])
    assert rs_res["status"] == "FAIL"
    kinds = {(h["kind"], h["ref"]) for h in rs_res["hallucinations"]}
    assert ("HALLUCINATED_IMPORT", "missing_mod") in kinds
    assert ("HALLUCINATED_SYMBOL", "crate::math::nonexistent") in kinds
    assert not any("crate::math::add" == ref for _, ref in kinds)


def test_ground_html_catches_webgl1_unsigned_int_without_extension(tmp_path: Path) -> None:
    ws = tmp_path / "gl_ws"
    ws.mkdir()
    (ws / "bad.html").write_text(
        "<!DOCTYPE html><html><head><title>GL Bad</title></head><body>"
        "<canvas id='c'></canvas><script>"
        "const gl = document.getElementById('c').getContext('webgl');"
        "gl.drawElements(gl.TRIANGLES, 3, gl.UNSIGNED_INT, 0);"
        "</script></body></html>",
        encoding="utf-8",
    )
    res_bad = rk_ground.check_code(ws, files=["bad.html"])
    assert res_bad["status"] == "FAIL"
    assert any(h["kind"] == "HALLUCINATED_WEBGL_API" for h in res_bad["hallucinations"])

    (ws / "ok_ext.html").write_text(
        "<!DOCTYPE html><html><head><title>GL Ext</title></head><body>"
        "<canvas id='c'></canvas><script>"
        "const gl = document.getElementById('c').getContext('webgl');"
        "gl.getExtension('OES_element_index_uint');"
        "gl.drawElements(gl.TRIANGLES, 3, gl.UNSIGNED_INT, 0);"
        "</script></body></html>",
        encoding="utf-8",
    )
    assert rk_ground.check_code(ws, files=["ok_ext.html"])["status"] == "PASS"

    (ws / "ok_gl2.html").write_text(
        "<!DOCTYPE html><html><head><title>GL2</title></head><body>"
        "<canvas id='c'></canvas><script>"
        "const gl = document.getElementById('c').getContext('webgl2');"
        "gl.drawElements(gl.TRIANGLES, 3, gl.UNSIGNED_INT, 0);"
        "</script></body></html>",
        encoding="utf-8",
    )
    assert rk_ground.check_code(ws, files=["ok_gl2.html"])["status"] == "PASS"

    (ws / "ok_u16.html").write_text(
        "<!DOCTYPE html><html><head><title>GL16</title></head><body>"
        "<canvas id='c'></canvas><script>"
        "const gl = document.getElementById('c').getContext('webgl');"
        "gl.drawElements(gl.TRIANGLES, 3, gl.UNSIGNED_SHORT, 0);"
        "</script></body></html>",
        encoding="utf-8",
    )
    assert rk_ground.check_code(ws, files=["ok_u16.html"])["status"] == "PASS"


def test_resilient_patch_applier_three_tiers() -> None:
    doc = (
        "<!DOCTYPE html>\n"
        "<style>\n"
        "  h1 {\n"
        "    font-size: 3rem;\n"
        "    color: transparent;\n"
        "  }\n"
        "  .hero-note { opacity: 0.7; }\n"
        "</style>\n"
    )
    # Tier 1: exact match
    out1, rec1 = rk_context.apply_search_replace_blocks(
        doc, [(".hero-note { opacity: 0.7; }", ".hero-note { opacity: 0.9; }")]
    )
    assert len(rec1) == 1 and rec1[0]["tier"] == "exact"
    assert ".hero-note { opacity: 0.9; }" in out1

    # Tier 2: indentation / whitespace mismatch
    out2, rec2 = rk_context.apply_search_replace_blocks(
        out1,
        [("    h1 {\n      font-size: 3rem;\n      color: transparent;\n    }", "  h1 {\n    font-size: 3rem;\n    color: #f8fafc;\n  }")],
    )
    assert len(rec2) == 1 and rec2[0]["tier"] == "whitespace_normalized"
    assert "color: #f8fafc;" in out2

    # Tier 3: fuzzy anchor match (minor punctuation/value drift >= 0.88)
    out3, rec3 = rk_context.apply_search_replace_blocks(
        out2,
        [("  h1 {\n    font-size: 3.1rem;\n    color: #f8fafc;\n  }", "  h1 {\n    font-size: 3.2rem;\n    color: #ffffff;\n  }")],
    )
    assert len(rec3) == 1 and rec3[0]["tier"] == "fuzzy_anchor"
    assert "color: #ffffff;" in out3

    # Unrelated block safely rejected
    out4, rec4 = rk_context.apply_search_replace_blocks(
        out3, [("nonexistent_selector { display: none; }", "body { margin: 0; }")]
    )
    assert rec4 == [] and out4 == out3


def test_slice_error_context_syntax_and_const_reassignment() -> None:
    lines = [f"const helper_{i} = {i};" for i in range(1, 601)]
    lines[155] = "pushFace([[-KX, R Y0=RY0, KZ]]); // syntax bug"
    doc = "\n".join(lines)

    sl_syntax = rk_context.slice_error_context(
        doc,
        ["JS syntax error in <script> #1: tmp.js:156 | Unexpected identifier 'Y0'"],
        max_lines=160,
    )
    sl_lines = [ln for ln in sl_syntax.splitlines() if ln.startswith("L")]
    assert len(sl_lines) <= 40
    assert "L156:" in sl_syntax
    assert "L1:" not in sl_syntax
    assert "L500:" not in sl_syntax

    # Runtime Assignment to constant variable without explicit line number
    lines2 = [f"// filler line {i}" for i in range(1, 601)]
    lines2[49] = "const totalFaces = 0;"
    lines2[419] = "totalFaces = 42;"
    doc2 = "\n".join(lines2)
    sl_const = rk_context.slice_error_context(
        doc2,
        ["Runtime JS error at 1280x800: pageerror: Assignment to constant variable."],
        max_lines=160,
    )
    assert "L50: const totalFaces = 0;" in sl_const
    assert "L420: totalFaces = 42;" in sl_const
    assert len([ln for ln in sl_const.splitlines() if ln.startswith("L")]) <= 40

    # Visual/VLM defect stays strictly capped at max_lines and captures backface culling
    lines3 = ["function drawScene() { return 1; }" if i % 40 == 0 else f"const v{i} = {i};" for i in range(1, 601)]
    lines3[299] = "    if (area > 0) continue; // backface cull"
    doc3 = "\n".join(lines3)
    sl_vis = rk_context.slice_error_context(
        doc3,
        ["[VLM visual defect] Castle occluded and missing faces, water plane slices facade"],
        max_lines=120,
    )
    assert len([ln for ln in sl_vis.splitlines() if ln.startswith("L")]) <= 120
    assert "L300:" in sl_vis and "area > 0" in sl_vis

    # Color NaN runtime error pulls both failing line AND color helper definition
    lines4 = [f"// line {i}" for i in range(1, 501)]
    lines4[24] = "const mixRGB = (a, b, t) => [a[0] + (b[0] - a[0]) * t];"
    lines4[262] = "grad.addColorStop(0.5, rgb(mixRGB(c1, c2)));"
    doc4 = "\n".join(lines4)
    sl_nan = rk_context.slice_error_context(
        doc4,
        ["Runtime JS error: pageerror: Failed to execute 'addColorStop' on 'CanvasGradient': 'rgb(NaN,49,41)' (L263:7)"],
        max_lines=160,
    )
    assert "L263:" in sl_nan and "L25:" in sl_nan and "mixRGB" in sl_nan
    assert len([ln for ln in sl_nan.splitlines() if ln.startswith("L")]) <= 60


def test_slice_error_context_webgl_runtime_errors() -> None:
    lines = [f"const filler_{i} = {i};" for i in range(1, 521)]
    lines[119] = "const locSun = gl.getUniformLocation(prog, 'uSunPos');"
    lines[299] = "gl.enableVertexAttribArray(aPos);"
    lines[300] = "gl.vertexAttribPointer(aPos, 3, gl.FLOAT, false, 0, 0);"
    lines[301] = "gl.uniform2fv(locSun, [0.2, 0.3, 0.4]);"
    lines[302] = "gl.drawElements(gl.TRIANGLES, count, gl.UNSIGNED_SHORT, 0);"
    doc = "\n".join(lines)

    sl_u = rk_context.slice_error_context(
        doc,
        ["WebGL runtime error: GL_INVALID_OPERATION: glUniform2fv: Uniform size does not match uniform method."],
        max_lines=100,
    )
    assert "L302: gl.uniform2fv" in sl_u
    assert "L303: gl.drawElements" in sl_u
    assert len([ln for ln in sl_u.splitlines() if ln.startswith("L")]) <= 100

    sl_a = rk_context.slice_error_context(
        doc,
        ["WebGL runtime error: INVALID_VALUE: enableVertexAttribArray: index out of range (1281)"],
        max_lines=100,
    )
    assert "L300: gl.enableVertexAttribArray" in sl_a
    assert "L301: gl.vertexAttribPointer" in sl_a
    assert len([ln for ln in sl_a.splitlines() if ln.startswith("L")]) <= 100


def test_slice_and_patch_antigravity_crash_guards() -> None:
    lines = [f"const filler_{i} = {i};" for i in range(1, 301)]
    lines[251] = "  const rot = (x, z) => [x, z];"
    lines[268] = "  const p1 = rot(-1, 1);"
    doc = "\n".join(lines)
    sl = rk_context.slice_error_context(
        doc,
        ["Runtime JS error at 1280x800: pageerror: rot is not defined (L269:12)"],
        max_lines=160,
    )
    assert "L252:   const rot = (x, z) => [x, z];" in sl
    assert "L269:   const p1 = rot(-1, 1);" in sl

    # No-op block rejected
    out_noop, app_noop = rk_context.apply_search_replace_blocks("const a = 1;\n", [("const a = 1;", "const a = 1;")])
    assert out_noop == "const a = 1;\n" and app_noop == []

    # Stray conflict marker in replacement rejected (prevents injecting SyntaxError '===')
    out_bad, app_bad = rk_context.apply_search_replace_blocks(
        "const a = 1;\n",
        [("const a = 1;", "const a = 2;\n=======\nconst b = 3;")],
    )
    assert out_bad == "const a = 1;\n" and app_bad == []

    # Accidental L123: prefixes copied from slice_error_context() stripped cleanly
    out_pfx, app_pfx = rk_context.apply_search_replace_blocks(
        "const a = 1;\nconst b = 2;\n",
        [("L1: const a = 1;\nL2: const b = 2;", "L1: const a = 10;\nL2: const b = 20;")],
    )
    assert out_pfx == "const a = 10;\nconst b = 20;\n"
    assert len(app_pfx) == 1 and app_pfx[0]["tier"] == "exact"


def test_context_summarize_savings_and_cli_brief(tmp_path: Path) -> None:
    ws = tmp_path / "sav_ws"
    (ws / ".rk").mkdir(parents=True)
    rk_context.record_cost_saving(ws, "map", 45_000, 500)
    rk_context.record_cost_saving(ws, "slice", 5_500, 500)
    sav = rk_context.summarize_savings(ws)
    assert sav["calls"] == 2
    assert sav["full_tokens"] == 50_500
    assert sav["sliced_tokens"] == 1_000
    assert sav["tokens_saved"] == 49_500
    assert sav["reduction_pct"] == 98.02
    assert sav["est_usd_saved"]["claude_sonnet"] > sav["est_usd_saved"]["deepseek_flash"]
    p = run_py("rk_context.py", ["--workspace", str(ws), "--savings", "--brief"])
    assert p.returncode == 0
    assert "SAVINGS calls=2 saved=49500/50500 tok" in p.stdout
    assert "Sonnet" in p.stdout and "Opus" in p.stdout


def test_callers_dependency_graph_cli_and_mcp(tmp_path: Path) -> None:
    _make_sample_project(tmp_path)
    (tmp_path / "service.py").write_text(
        "\n".join(
            [
                "from pkg.math_ops import Calculator, add_numbers",
                "",
                "# add_numbers(999, 999) comment should be ignored",
                "def compute_total(x: int) -> int:",
                "    calc = Calculator()",
                "    return add_numbers(calc.multiply(x, 2), 1)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 1. Plain Python symbol callers (excludes def line and comment line, includes TS & imports)
    res_add = rk_context.find_callers(tmp_path, "add_numbers")
    assert res_add["status"] == "PASS"
    assert any(d["path"] == "pkg/math_ops.py" for d in res_add["definitions"])
    assert any(c["path"] == "cli_tool.py" and c["enclosing"] == "main" for c in res_add["callers"])
    assert any(c["path"] == "service.py" and c["enclosing"] == "compute_total" for c in res_add["callers"])
    assert all("comment should be ignored" not in c["snippet"] for c in res_add["callers"])
    assert all(not c["snippet"].startswith("def add_numbers") for c in res_add["callers"])
    assert res_add["est_tokens_raw"] > 0

    # 2. Class.method callers
    res_mul = rk_context.find_callers(tmp_path, "Calculator.multiply")
    assert res_mul["status"] == "PASS"
    assert any(c["path"] == "service.py" and "calc.multiply(" in c["snippet"] for c in res_mul["callers"])
    assert any(c["path"] == "cli_tool.py" for c in res_mul["callers"])

    # 3. TypeScript callers
    res_ping = rk_context.find_callers(tmp_path, "ping")
    assert res_ping["status"] == "PASS"
    assert any(c["path"] == "web/app.ts" for c in res_ping["callers"])

    # 4. Missing symbol returns FAIL cleanly
    assert rk_context.find_callers(tmp_path, "nonexistent_fn_xyz")["status"] == "FAIL"

    # 5. CLI --callers --brief
    cli = run_py("rk_context.py", ["--workspace", str(tmp_path), "--callers", "add_numbers", "--brief"])
    assert cli.returncode == 0
    assert "DEF pkg/math_ops.py:L" in cli.stdout
    assert "service.py:L" in cli.stdout
    assert "# callers_stats:" in cli.stdout

    # 6. MCP rk_context action="callers"
    mcp_resp = rk_mcp.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "rk_context", "arguments": {"action": "callers", "name": "ping"}},
        },
        tmp_path,
    )
    assert mcp_resp is not None and not mcp_resp["result"]["isError"]
    payload = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert payload["status"] == "PASS" and payload["caller_count"] >= 1


def test_apply_patch_file_cli_and_rewrite_nudge(tmp_path: Path) -> None:
    import importlib

    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    rk_gate = importlib.import_module("rk_gate")

    _make_sample_project(tmp_path)
    target = tmp_path / "pkg" / "math_ops.py"

    # 1. Exact + whitespace-normalized + fuzzy_anchor patch blocks
    patch_exact = (
        "<<<<<<< SEARCH\n"
        "def add_numbers(x: int, y: int = 1, *, scale: int = DEFAULT_SCALE) -> int:\n"
        "    return (x + y) * scale\n"
        "=======\n"
        "def add_numbers(x: int, y: int = 1, *, scale: int = DEFAULT_SCALE) -> int:\n"
        "    return (x + y) * scale + 0\n"
        ">>>>>>> REPLACE\n"
    )
    r_exact = rk_context.apply_patch_file(tmp_path, "pkg/math_ops.py", patch_exact)
    assert r_exact["status"] == "PASS"
    assert r_exact["tiers"] == ["exact"]
    assert r_exact["token_reduction_pct"] > 50.0
    assert "return (x + y) * scale + 0" in target.read_text(encoding="utf-8")

    # Whitespace-normalized match
    patch_ws = (
        "<<<<<<< SEARCH\n"
        "  def helper_0(val: int) -> int:\n"
        "      return val + 0\n"
        "=======\n"
        "def helper_0(val: int) -> int:\n"
        "    return val + 100\n"
        ">>>>>>> REPLACE\n"
    )
    r_ws = rk_context.apply_patch_file(tmp_path, "pkg/math_ops.py", patch_ws)
    assert r_ws["status"] == "PASS" and r_ws["tiers"] == ["whitespace_normalized"]

    # Fuzzy anchor match (tiny typo in anchor)
    patch_fz = (
        "<<<<<<< SEARCH\n"
        "def helper_1(val: int) -> int:\n"
        "    return val + 1  # tiny drift comment\n"
        "=======\n"
        "def helper_1(val: int) -> int:\n"
        "    return val + 101\n"
        ">>>>>>> REPLACE\n"
    )
    # Use a longer block so ratio >= 0.88 and unique margin >= 0.03
    long_f = tmp_path / "long_mod.py"
    long_lines = [f"def fn_{i}(alpha: int, beta: int) -> int:\n    return alpha + beta + {i}\n" for i in range(15)]
    long_f.write_text("\n".join(long_lines), encoding="utf-8")
    patch_fz = (
        "<<<<<<< SEARCH\n"
        "def fn_7(alpha: int, beta: int) -> int:\n"
        "    return alpha + beta + 7\n"
        "\n"
        "def fn_8(alpha: int, beta: int) -> int:\n"
        "    return alpha + beta + 80\n"
        "=======\n"
        "def fn_7(alpha: int, beta: int) -> int:\n"
        "    return alpha + beta + 7\n"
        "\n"
        "def fn_8(alpha: int, beta: int) -> int:\n"
        "    return alpha + beta + 88\n"
        ">>>>>>> REPLACE\n"
    )
    r_fz = rk_context.apply_patch_file(tmp_path, "long_mod.py", patch_fz)
    assert r_fz["status"] == "PASS" and r_fz["tiers"] == ["fuzzy_anchor"]

    # 2. Secret path and traversal blocked
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")
    assert rk_context.apply_patch_file(tmp_path, ".env", patch_exact)["status"] == "FAIL"
    assert rk_context.apply_patch_file(tmp_path, "../escape.py", patch_exact)["status"] == "FAIL"

    # 3. CLI --patch --patch-file --brief
    pfile = tmp_path / "fix.patch"
    pfile.write_text(
        "<<<<<<< SEARCH\n"
        "def helper_2(val: int) -> int:\n"
        "    return val + 2\n"
        "=======\n"
        "def helper_2(val: int) -> int:\n"
        "    return val + 202\n"
        ">>>>>>> REPLACE\n",
        encoding="utf-8",
    )
    cli = run_py(
        "rk_context.py",
        ["--workspace", str(tmp_path), "--patch", "pkg/math_ops.py", "--patch-file", str(pfile), "--brief"],
    )
    assert cli.returncode == 0
    assert "PATCH_PASS pkg/math_ops.py applied=1/1" in cli.stdout
    assert "out tok)" in cli.stdout

    # 4. [RK-COST] full-file rewrite nudge in rk_gate.evaluate_post_tool
    big_body = "\n".join(f"VAR_{i} = {i}" for i in range(280)) + "\n"
    big_p = tmp_path / "big_mod.py"
    big_p.write_text(big_body, encoding="utf-8")
    # Brand-new creation (Overwrite=False, first write) -> silent
    msg_new = rk_gate.evaluate_post_tool(
        "antigravity",
        {"toolCall": {"name": "write_file", "args": {"Path": "big_mod.py", "Overwrite": False, "Content": big_body}}},
        tmp_path,
    )
    assert "[RK-COST] Full-file rewrite" not in msg_new

    # Full-file rewrite (Overwrite=True, >250 lines) -> [RK-COST] nudge
    msg_ow = rk_gate.evaluate_post_tool(
        "antigravity",
        {"toolCall": {"name": "write_file", "args": {"Path": "big_mod.py", "Overwrite": True, "Content": big_body}}},
        tmp_path,
    )
    assert "[RK-COST] Full-file rewrite on big_mod.py (280 lines)" in msg_ow

    # Small file rewrite -> silent
    small_body = "X = 1\nY = 2\n"
    small_p = tmp_path / "small_mod.py"
    small_p.write_text(small_body, encoding="utf-8")
    msg_sm = rk_gate.evaluate_post_tool(
        "antigravity",
        {"toolCall": {"name": "write_file", "args": {"Path": "small_mod.py", "Overwrite": True, "Content": small_body}}},
        tmp_path,
    )
    assert "[RK-COST] Full-file rewrite" not in msg_sm


def _make_ts_project(ws: Path) -> None:
    (ws / ".rk").mkdir(parents=True, exist_ok=True)
    (ws / "package.json").write_text(
        json.dumps({"name": "ts-demo", "dependencies": {"zod": "^3.23.0", "@scope/real": "^1.0.0"}}) + "\n",
        encoding="utf-8",
    )
    (ws / "tsconfig.json").write_text(
        '{\n  // JSONC comment allowed\n  "compilerOptions": {\n    "baseUrl": ".",\n    "paths": {\n      "@/*": ["src/*"],\n    },\n  },\n}\n',
        encoding="utf-8",
    )
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "src" / "utils.ts").write_text(
        "\n".join(
            [
                "export function formatPrice(amount: number, currency = 'USD', opts?: { compact?: boolean }): string {",
                "  return `${amount} ${currency}`;",
                "}",
                "export const mergeMaps = (base: Map<string, number>, extra: Map<string, number>): number => base.size + extra.size;",
                "export function joinTags(prefix: string, ...items: string[]): string {",
                "  return prefix + items.join(',');",
                "}",
                "export type PriceFmt = string;",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    ("code", "expected_kind"),
    [
        ("import { x } from '@/ghost';\nexport const a = x;\n", "HALLUCINATED_IMPORT"),
        ("import { nonexistentFn } from '@/utils';\nexport const a = nonexistentFn;\n", "HALLUCINATED_SYMBOL"),
        ("import fakeLib from 'totally-fake-npm-pkg';\nexport const a = fakeLib;\n", "HALLUCINATED_PACKAGE"),
        ("import { helper } from '@fake/scoped-lib';\nexport const a = helper;\n", "HALLUCINATED_PACKAGE"),
        ("import { formatPrice } from '@/utils';\nexport const p = formatPrice();\n", "HALLUCINATED_ARITY"),
        ("import { mergeMaps } from '@/utils';\nconst m = new Map<string, number>();\nexport const n = mergeMaps(m, m, m);\n", "HALLUCINATED_ARITY"),
    ],
)
def test_rk_ground_ts_deep_hallucinations(tmp_path: Path, code: str, expected_kind: str) -> None:
    _make_ts_project(tmp_path)
    (tmp_path / "src" / "bad.ts").write_text(code, encoding="utf-8")
    res = rk_ground.check_code(tmp_path, files=["src/bad.ts"], strict_deps=True)
    assert res["status"] == "FAIL", res
    assert any(h["kind"] == expected_kind for h in res["hallucinations"]), res


@pytest.mark.parametrize(
    "code",
    [
        "import { formatPrice } from '@/utils';\nexport const p = formatPrice(10);\n",
        "import { formatPrice } from '@/utils';\nexport const p = formatPrice(10, 'EUR');\n",
        "import { z } from 'zod';\nimport { something } from 'zod/v3';\nimport { real } from '@scope/real';\nexport const ok = [z, something, real];\n",
        "import fs from 'node:fs';\nimport path from 'path';\nexport const ok = [fs, path];\n",
        "import { joinTags } from '@/utils';\nconst vals = ['a', 'b'];\nexport const s = joinTags('p:', 'x', 'y');\nexport const s2 = joinTags(...vals);\n",
        "import { mergeMaps, type PriceFmt } from '@/utils';\nconst m = new Map<string, number>();\nexport const n = mergeMaps(m, m);\nexport type T = PriceFmt;\n",
    ],
)
def test_rk_ground_ts_deep_valid_cases(tmp_path: Path, code: str) -> None:
    _make_ts_project(tmp_path)
    (tmp_path / "src" / "good.ts").write_text(code, encoding="utf-8")
    res = rk_ground.check_code(tmp_path, files=["src/good.ts"], strict_deps=True)
    assert res["status"] == "PASS", res
