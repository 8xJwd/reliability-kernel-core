"""2-Strikes rollback circuit breaker, batch state, and 6-pillar rk_judge tests."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from tests._kernel_helpers import REPO_ROOT, _make_clean_project, rk_judge, run_py


def test_state_circuit_breaker_and_rollback(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True)
    tracked = repo / "app.py"
    tracked.write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    assert run_py("rk_state.py", ["--workspace", str(repo), "--init", "Fix app"]).returncode == 0
    assert run_py("rk_state.py", ["--workspace", str(repo), "--add-milestone", "M1", "code", "Tests pass"]).returncode == 0
    # Duplicate ID rejected
    assert run_py("rk_state.py", ["--workspace", str(repo), "--add-milestone", "M1", "code", "Dup"]).returncode == 1
    # Unknown ID rejected
    assert run_py("rk_state.py", ["--workspace", str(repo), "--start", "NOPE"]).returncode == 1
    assert run_py("rk_state.py", ["--workspace", str(repo), "--start", "M1"]).returncode == 0

    # Stop gate blocks premature finish on stop & post_invocation
    p_stop = run_py("rk_gate.py", ["--platform", "antigravity", "--event", "stop", "--workspace", str(repo)], stdin_obj={})
    assert json.loads(p_stop.stdout)["decision"] == "continue"
    # Respects continuationActive & USER_CANCELED
    p_cont = run_py("rk_gate.py", ["--platform", "antigravity", "--event", "stop", "--workspace", str(repo)], stdin_obj={"continuationActive": True})
    assert json.loads(p_cont.stdout)["decision"] == "allow"
    p_cancel = run_py("rk_gate.py", ["--platform", "antigravity", "--event", "stop", "--workspace", str(repo)], stdin_obj={"terminationReason": "USER_CANCELED"})
    assert json.loads(p_cancel.stdout)["decision"] == "allow"

    # Mutate tracked file & stage it
    tracked.write_text("x = BROKEN\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(repo), check=True)

    # Strike 1 -> exit 0, SINGLE_TARGETED_FIX
    f1 = run_py("rk_state.py", ["--workspace", str(repo), "--record-failure", "M1", "--reason", "Err1"])
    assert f1.returncode == 0
    assert json.loads(f1.stdout)["action"] == "SINGLE_TARGETED_FIX"

    # Strike 2 -> exit 2, RUN_ROLLBACK_AND_FRESH_CONTEXT
    f2 = run_py("rk_state.py", ["--workspace", str(repo), "--record-failure", "M1", "--reason", "Err2"])
    assert f2.returncode == 2
    assert json.loads(f2.stdout)["circuit_breaker_tripped"] is True

    # Rollback restores clean tracked file & keeps .rk/handoff_M1.json
    rb = run_py("rk_state.py", ["--workspace", str(repo), "--rollback-and-brief", "M1"])
    assert rb.returncode == 0
    assert tracked.read_text(encoding="utf-8") == "x = 1\n"
    assert (repo / ".rk" / "handoff_M1.json").is_file()

    # Strike 3 -> exit 3, HALT_AND_ESCALATE_HUMAN
    f3 = run_py("rk_state.py", ["--workspace", str(repo), "--record-failure", "M1", "--reason", "Err3"])
    assert f3.returncode == 3
    assert json.loads(f3.stdout)["action"] == "HALT_AND_ESCALATE_HUMAN"

    # Mark pass -> stop gate allows
    assert run_py("rk_state.py", ["--workspace", str(repo), "--mark-pass", "M1"]).returncode == 0
    p_done = run_py("rk_gate.py", ["--platform", "antigravity", "--event", "stop", "--workspace", str(repo)], stdin_obj={})
    assert json.loads(p_done.stdout)["decision"] == "allow"


def test_v2_batch_state_and_clean_evaluator_tools(tmp_path: Path) -> None:
    eval_text = (REPO_ROOT / ".agents" / "agents" / "independent-evaluator.md").read_text(
        encoding="utf-8"
    )
    assert "view_file" in eval_text
    assert "grep_search" in eval_text
    assert "run_command" in eval_text
    assert "write_file" not in eval_text

    ws = tmp_path / "batch_state"
    ws.mkdir()
    bi = run_py(
        "rk_state.py",
        [
            "--workspace",
            str(ws),
            "--batch-init",
            "Multi milestone goal",
            "--milestones",
            "M1:code:Fix backend|M2:ui:Fix dashboard",
        ],
    )
    assert bi.returncode == 0
    assert json.loads(bi.stdout)["started"] == "M1"

    bp = run_py("rk_state.py", ["--workspace", str(ws), "--batch-pass", "M1,M2"])
    assert bp.returncode == 0
    doc = json.loads((ws / ".rk" / "feature_list.json").read_text(encoding="utf-8"))
    assert all(f["passes"] is True and f["status"] == "completed" for f in doc["features"])


def test_v01_judge_clean_workspace_scores_all_tens_and_writes_receipt(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "clean_proj"
    ws.mkdir()
    _make_clean_project(ws)

    report = rk_judge.judge_workspace(ws, mode="fast", strict_10=True)
    assert report["status"] == "PASS"
    assert report["overall_score"] == 10.0
    assert report["all_tens"] is True
    assert report["defect_count"] == 0
    assert report["fix_hints"] == []
    assert all(report["pillar_scores"][p] == 10.0 for p in rk_judge.PILLAR_ORDER)

    receipt = ws / ".rk" / "judge_report.json"
    assert receipt.is_file()
    assert b"\r\n" not in receipt.read_bytes()

    cli = run_py("rk_judge.py", ["--workspace", str(ws), "--strict-10", "--brief"])
    assert cli.returncode == 0, cli.stdout + cli.stderr
    cli_doc = json.loads(cli.stdout)
    assert cli_doc["status"] == "PASS"
    assert cli_doc["all_tens"] is True


def test_v01_judge_detects_all_6_pillar_defects_with_exact_fix_hints(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "flawed_proj"
    ws.mkdir()
    _make_clean_project(ws)

    # Pillar 1: raw secret file, personal path leak, missing lockfile for installed skill
    (ws / (".e" + "nv")).write_text("SECRET=123\n", encoding="utf-8", newline="\n")
    (ws / "config_leak.py").write_text(
        'USER_DIR = r"C:\\\\' + 'Us' + 'ers\\\\' + 'alicepersonal\\\\project"\n',
        encoding="utf-8",
        newline="\n",
    )
    sk = ws / ".agents" / "skills" / "demo-skill"
    sk.mkdir(parents=True)
    (sk / "SKILL.md").write_text(
        "---\nname: demo-skill\ndescription: Demo\n---\n\n# Demo\n",
        encoding="utf-8",
        newline="\n",
    )

    # Pillar 2: bare except, mutable default, CRLF despite .gitattributes eol=lf
    (ws / ".gitattributes").write_text("* text=auto eol=lf\n", encoding="utf-8", newline="\n")
    (ws / "bad_code.py").write_bytes(
        b"def f(items=[]):\r\n"
        b"    try:\r\n"
        b"        return len(items)\r\n"
        b"    except:\r\n"
        b"        return 0\r\n"
    )

    # Pillar 3: hollow test + failing verification receipt
    (ws / "tests" / "test_hollow.py").write_text(
        "def test_does_nothing() -> None:\n    x = 1 + 1\n    _ = x\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / ".rk").mkdir(exist_ok=True)
    (ws / ".rk" / "last_verify.json").write_text(
        json.dumps({"domain": "code", "overall": "FAIL"}),
        encoding="utf-8",
        newline="\n",
    )

    # Pillar 4: unresolved comment marker, NotImplementedError, pending requirement
    (ws / "incomplete.py").write_text(
        f"# {'TO' + 'DO'}: implement\n"
        "def work() -> None:\n"
        "    raise NotImplementedError\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / ".rk" / "requirements.json").write_text(
        json.dumps(
            {
                "mode": "SLOW_PATH",
                "verbatim_prompt": "Finish",
                "requirements": [{"id": "REQ-01", "status": "pending"}],
            }
        ),
        encoding="utf-8",
        newline="\n",
    )

    # Pillar 5: broken README link & broken hook script ref
    (ws / "README.md").write_text(
        "# Broken\n\nSee [missing](does_not_exist.md).\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / ".agents" / "skills" / "reliability-kernel" / "scripts").mkdir(parents=True)
    (ws / ".agents" / "hooks.json").write_text(
        json.dumps({"PostInvocation": [{"command": "python skills/reliability-kernel/scripts/rk_missing.py"}]}),
        encoding="utf-8",
        newline="\n",
    )

    # Pillar 6: malformed JSON, corrupt PNG magic header, unbalanced HTML script
    (ws / "broken.json").write_text("{bad json", encoding="utf-8", newline="\n")
    (ws / "docs" / "assets" / "banner.png").write_bytes(b"NOTAPNG" + b"\x00" * 150)
    (ws / "index.html").write_text("<html><script>console.log(1)</html>", encoding="utf-8", newline="\n")

    report = rk_judge.judge_workspace(ws, mode="fast", strict_10=True)
    assert report["status"] == "FAIL"
    assert report["all_tens"] is False
    for pillar in rk_judge.PILLAR_ORDER:
        assert report["pillar_scores"][pillar] < 10.0, (pillar, report["pillar_scores"])

    found_ids = {d["id"] for d in report["defects"]}
    expected_ids = {
        "SEC-ENV-FILE",
        "SEC-PII-PATH",
        "SEC-LOCK-MISSING",
        "CODE-BARE-EXCEPT",
        "CODE-MUTABLE-DEFAULT",
        "CODE-CRLF-ENDINGS",
        "TEST-HOLLOW",
        "TEST-LAST-VERIFY-FAIL",
        "REQ-COMMENT-PLACEHOLDER",
        "REQ-NOT-IMPLEMENTED",
        "REQ-PENDING",
        "DOC-BROKEN-LINKS",
        "DOC-HOOK-MISSING-SCRIPT",
        "CRAFT-BAD-JSON",
        "CRAFT-CORRUPT-MEDIA",
        "CRAFT-BAD-HTML",
    }
    assert expected_ids <= found_ids, (expected_ids - found_ids, found_ids)
    assert len(report["fix_hints"]) >= 6

    cli = run_py("rk_judge.py", ["--workspace", str(ws), "--strict-10"])
    assert cli.returncode == 1


def test_v01_judge_hook_mode_and_installer_roundtrip(tmp_path: Path) -> None:
    ws = tmp_path / "inst_judge"
    ws.mkdir()
    _make_clean_project(ws)

    inst = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(ws),
            "--platforms",
            "antigravity",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    inst_doc = json.loads(inst.stdout)
    assert inst_doc["status"] == "ok"
    assert (ws / ".agents" / "skills" / "reliability-kernel" / "scripts" / "rk_judge.py").is_file()

    hooks_doc = json.loads((ws / ".agents" / "hooks.json").read_text(encoding="utf-8"))
    post_cmds = [h["command"] for h in hooks_doc["reliability-kernel"]["PostInvocation"]]
    assert any("rk_judge.py --from-hook" in cmd for cmd in post_cmds)

    hook_run = run_py(
        "rk_judge.py",
        ["--from-hook"],
        stdin_obj={"workspacePaths": [str(ws)]},
    )
    assert hook_run.returncode == 0, hook_run.stdout + hook_run.stderr
    assert (ws / ".rk" / "judge_report.json").is_file()

    status_run = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--status"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    status_doc = json.loads(status_run.stdout)
    assert status_doc["judge_report_present"] is True

    subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--uninstall"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert not (ws / ".agents" / "skills" / "reliability-kernel" / "scripts" / "rk_judge.py").exists()
    assert not (ws / ".rk" / "judge_report.json").exists()


def test_v01_judge_live_repo_invariants_at_ten() -> None:
    report = rk_judge.judge_workspace(REPO_ROOT, mode="fast", write_receipt=False)
    for pillar in (
        "security_and_hygiene",
        "code_quality",
        "tests_and_verification",
        "docs_and_contracts",
        "platform_and_media_craft",
    ):
        assert report["pillar_scores"][pillar] == 10.0, (pillar, report["defects"])
    non_transient_req_defects = [
        d for d in report["defects"] if d["id"] in ("REQ-COMMENT-PLACEHOLDER", "REQ-NOT-IMPLEMENTED")
    ]
    assert non_transient_req_defects == [], non_transient_req_defects


def test_v01_judge_prunes_3000_node_modules_fast_and_catches_ci_defects(
    tmp_path: Path,
) -> None:
    import time

    ws = tmp_path / "perf_ws"
    ws.mkdir()
    _make_clean_project(ws)
    (ws / ".github" / "workflows").mkdir(parents=True)
    (ws / ".github" / "workflows" / "ci.yml").write_text(
        "name: partial\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
        newline="\n",
    )
    nm = ws / "node_modules"
    for pkg_i in range(60):
        d = nm / f"pkg_{pkg_i}"
        d.mkdir(parents=True)
        for f_i in range(50):
            (d / f"file_{f_i}.js").write_text("module.exports = 1;\n", encoding="utf-8")

    t0 = time.perf_counter()
    report = rk_judge.judge_workspace(ws, mode="fast", write_receipt=False)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 500.0, f"node_modules pruning took {elapsed_ms:.1f} ms"
    found_ids = {d["id"] for d in report["defects"]}
    assert "DOC-CI-INCOMPLETE" in found_ids, found_ids

    t1 = time.perf_counter()
    hook_res = run_py("rk_judge.py", ["--from-hook"], stdin_obj={"workspacePaths": [str(ws)]})
    hook_ms = (time.perf_counter() - t1) * 1000.0
    assert hook_res.returncode == 0
    assert hook_ms < 1500.0, f"hook execution took {hook_ms:.1f} ms"
