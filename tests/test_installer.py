"""Platform installer merge, orphan cleanup, uninstall, and global installer parity tests."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tests._kernel_helpers import REPO_ROOT


def test_v01_installer_hook_merge_clean_uninstall_and_global_parity(tmp_path: Path) -> None:
    # 1. install.py preserves existing user top-level list hooks (Codex & OpenHands)
    proj = tmp_path / "user_hooks_proj"
    (proj / ".codex").mkdir(parents=True)
    (proj / ".openhands").mkdir(parents=True)
    (proj / ".codex" / "hooks.json").write_text(
        json.dumps(
            {
                "PreToolUse": [
                    {
                        "matcher": "custom",
                        "hooks": [{"type": "command", "command": "echo user-codex"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (proj / ".openhands" / "hooks.json").write_text(
        json.dumps(
            {
                "stop": [
                    {
                        "matcher": "custom",
                        "hooks": [{"command": "echo user-oh"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    p_in = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(proj),
            "--platforms",
            "codex,openhands",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert json.loads(p_in.stdout)["lock_status"] == "PASS"

    codex_doc = json.loads((proj / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    codex_cmds = [
        h.get("command", "")
        for entry in codex_doc["PreToolUse"]
        for h in entry.get("hooks", [])
    ]
    assert "echo user-codex" in codex_cmds
    assert any("rk_gate.py" in c for c in codex_cmds)

    oh_doc = json.loads((proj / ".openhands" / "hooks.json").read_text(encoding="utf-8"))
    oh_cmds = [
        h.get("command", "")
        for entry in oh_doc["stop"]
        for h in entry.get("hooks", [])
    ]
    assert "echo user-oh" in oh_cmds
    assert any("rk_gate.py" in c for c in oh_cmds)

    # 2. install.py --uninstall cleans runtime state, telemetry, ab_benchmark_report.json, and .agents/.rk/
    (proj / ".rk").mkdir(exist_ok=True)
    for orphan in (
        "symbol_index.json",
        "cost_telemetry.json",
        "session_pulse.json",
        "pending_alert.json",
        "ab_benchmark_report.json",
    ):
        (proj / ".rk" / orphan).write_text("{}", encoding="utf-8")
    (proj / ".agents" / ".rk").mkdir(parents=True, exist_ok=True)
    (proj / ".agents" / ".rk" / "temp.json").write_text("{}", encoding="utf-8")

    p_un = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(proj), "--uninstall"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    un_doc = json.loads(p_un.stdout)
    assert un_doc["status"] == "uninstalled"
    assert not (proj / ".rk").exists()
    assert not (proj / ".agents" / ".rk").exists()
    codex_after = json.loads((proj / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    assert len(codex_after["PreToolUse"]) == 1
    assert codex_after["PreToolUse"][0]["hooks"][0]["command"] == "echo user-codex"

    # 3. install_global_antigravity.py --status and --uninstall (--dry-run vs --apply)
    gdir = tmp_path / "global_parity"
    (gdir / "rules").mkdir(parents=True)
    (gdir / "rules" / "user-custom.md").write_text("# User custom\n", encoding="utf-8")
    (gdir / "hooks.json").write_text(json.dumps({"my-user-plugin": {"PreToolUse": []}}), encoding="utf-8")

    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "install_global_antigravity.py"),
            "--apply",
            "--config-dir",
            str(gdir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    p_st = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "install_global_antigravity.py"),
            "--status",
            "--config-dir",
            str(gdir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    st = json.loads(p_st.stdout)
    assert st["installed"] is True
    assert st["custom_rules_count"] == 1
    assert st["other_hook_groups"] == ["my-user-plugin"]

    p_ug_dry = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "install_global_antigravity.py"),
            "--uninstall",
            "--dry-run",
            "--config-dir",
            str(gdir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(p_ug_dry.stdout)["applied"] is False
    assert (gdir / "rules" / "rk-core.md").is_file()

    p_ug_app = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "install_global_antigravity.py"),
            "--uninstall",
            "--apply",
            "--config-dir",
            str(gdir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    ug = json.loads(p_ug_app.stdout)
    assert ug["applied"] is True
    assert not (gdir / "skills" / "reliability-kernel").exists()
    assert not (gdir / "rules" / "rk-core.md").exists()
    assert not (gdir / "agents" / "independent-evaluator.md").exists()
    assert (gdir / "rules" / "user-custom.md").read_text(encoding="utf-8") == "# User custom\n"
    hooks_after = json.loads((gdir / "hooks.json").read_text(encoding="utf-8"))
    assert "reliability-kernel" not in hooks_after
    assert "my-user-plugin" in hooks_after


def test_v01_installer_preserves_empty_user_keys_and_cleans_claude_gemini_orphans(
    tmp_path: Path,
) -> None:
    # Case A: Clean workspace install -> uninstall leaves zero orphan settings files.
    clean_ws = tmp_path / "clean_ws"
    clean_ws.mkdir()
    r_in = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(clean_ws),
            "--platforms",
            "all",
            "--with-mcp",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert json.loads(r_in.stdout)["lock_status"] == "PASS"
    r_un = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(clean_ws),
            "--uninstall",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert json.loads(r_un.stdout)["status"] == "uninstalled"
    assert not (clean_ws / ".claude" / "settings.json").exists()
    assert not (clean_ws / ".gemini" / "settings.json").exists()
    remaining = [p for p in clean_ws.rglob("*") if p.is_file()]
    assert remaining == []

    # Case B: Pre-existing empty user keys (e.g. permissions.allow: []) & custom config survive uninstall.
    user_ws = tmp_path / "user_ws"
    (user_ws / ".claude").mkdir(parents=True)
    (user_ws / ".gemini").mkdir(parents=True)
    (user_ws / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": []}, "env": {"MY_FLAG": "1"}}),
        encoding="utf-8",
    )
    (user_ws / ".gemini" / "settings.json").write_text(
        json.dumps({"context": {"fileName": ["CUSTOM.md"]}}),
        encoding="utf-8",
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(user_ws),
            "--platforms",
            "claude,gemini",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(user_ws),
            "--uninstall",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    claude_after = json.loads(
        (user_ws / ".claude" / "settings.json").read_text(encoding="utf-8")
    )
    assert claude_after == {"permissions": {"allow": []}, "env": {"MY_FLAG": "1"}}
    gemini_after = json.loads(
        (user_ws / ".gemini" / "settings.json").read_text(encoding="utf-8")
    )
    assert gemini_after == {"context": {"fileName": ["CUSTOM.md"]}}

    # Case C: Pre-existing Gemini hooksConfig alongside user keys is NOT deleted on uninstall.
    gem_ws = tmp_path / "gem_cfg_ws"
    (gem_ws / ".gemini").mkdir(parents=True)
    (gem_ws / ".gemini" / "settings.json").write_text(
        json.dumps({"hooksConfig": {"enabled": True}, "theme": "dark"}),
        encoding="utf-8",
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(gem_ws),
            "--platforms",
            "gemini",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(gem_ws),
            "--uninstall",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    gem_c_after = json.loads(
        (gem_ws / ".gemini" / "settings.json").read_text(encoding="utf-8")
    )
    assert gem_c_after == {"hooksConfig": {"enabled": True}, "theme": "dark"}

    # Case D: Pre-existing empty user hook arrays (e.g. hooks.PreToolUse: []) survive uninstall.
    hook_ws = tmp_path / "empty_hook_ws"
    (hook_ws / ".claude").mkdir(parents=True)
    (hook_ws / ".claude" / "settings.json").write_text(
        json.dumps({"hooks": {"PreToolUse": []}}),
        encoding="utf-8",
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(hook_ws),
            "--platforms",
            "claude",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(hook_ws),
            "--uninstall",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    claude_d_after = json.loads(
        (hook_ws / ".claude" / "settings.json").read_text(encoding="utf-8")
    )
    assert claude_d_after == {"hooks": {"PreToolUse": []}}


def test_v02_multihost_mcp_and_seven_host_judge_parity(tmp_path: Path) -> None:
    ws = tmp_path / "mcp_parity_ws"
    (ws / ".cursor").mkdir(parents=True)
    (ws / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"custom-claude": {"command": "echo"}}}),
        encoding="utf-8",
        newline="\n",
    )
    (ws / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"custom-cursor": {"command": "echo"}}}),
        encoding="utf-8",
        newline="\n",
    )

    p_in = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(ws),
            "--platforms",
            "all",
            "--with-mcp",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    in_doc = json.loads(p_in.stdout)
    assert in_doc["lock_status"] == "PASS"
    expected_mcp = [".agents/mcp_config.json", ".mcp.json", ".cursor/mcp.json"]
    assert sorted(in_doc["mcp_configs"]) == sorted(expected_mcp)

    for rel_hook in (
        ".agents/hooks.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".gemini/settings.json",
        ".codex/hooks.json",
        ".openhands/hooks.json",
        ".github/hooks/hooks.json",
    ):
        hook_txt = (ws / rel_hook).read_text(encoding="utf-8")
        assert "rk_judge.py" in hook_txt and "--from-hook" in hook_txt

    for rel_mcp in expected_mcp:
        mcp_doc = json.loads((ws / rel_mcp).read_text(encoding="utf-8"))
        assert "reliability-kernel" in mcp_doc["mcpServers"]
    assert "custom-claude" in json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    assert (
        "custom-cursor"
        in json.loads((ws / ".cursor" / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    )

    p_st = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--status"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    st_doc = json.loads(p_st.stdout)
    assert sorted(st_doc["mcp_configs_configured"]) == sorted(expected_mcp)

    p_un = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--uninstall"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert json.loads(p_un.stdout)["status"] == "uninstalled"
    assert not (ws / ".agents" / "mcp_config.json").exists()
    claude_mcp = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    cursor_mcp = json.loads((ws / ".cursor" / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    assert list(claude_mcp.keys()) == ["custom-claude"]
    assert list(cursor_mcp.keys()) == ["custom-cursor"]


def test_v02_installer_doctor_healthy_and_degraded(tmp_path: Path) -> None:
    ws = tmp_path / "doctor_ws"
    ws.mkdir()
    subprocess.run(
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

    p_ok = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--doctor"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
    doc_ok = json.loads(p_ok.stdout)
    assert doc_ok["overall_status"] == "HEALTHY"
    assert doc_ok["lockfile_audit"]["audit_status"] == "PASS"
    assert doc_ok["lockfile_audit"]["lf_ok"] is True
    assert str(tmp_path) not in p_ok.stdout
    home_posix = Path.home().as_posix().lower()
    assert home_posix not in p_ok.stdout.lower()
    assert str(Path.home()).lower() not in p_ok.stdout.lower()

    lock_p = ws / ".rk" / "capabilities.lock.json"
    os.chmod(lock_p, 0o644)
    lock_p.write_bytes(lock_p.read_bytes().replace(b"\n", b"\r\n"))

    p_bad = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--doctor"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert p_bad.returncode == 1
    doc_bad = json.loads(p_bad.stdout)
    assert doc_bad["overall_status"] == "DEGRADED"
    assert doc_bad["lockfile_audit"]["lf_ok"] is False
    assert doc_bad["recommendations"]


def test_install_profile_eco_status_and_uninstall(tmp_path: Path) -> None:
    ws = tmp_path / "profile_ws"
    p_in = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(ws),
            "--platforms",
            "claude",
            "--profile",
            "eco",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    in_doc = json.loads(p_in.stdout)
    assert in_doc["profile"] == "eco"
    assert (ws / ".rk" / "profile.json").is_file()

    p_st = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--status"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert json.loads(p_st.stdout)["profile"] == "eco"

    subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(ws), "--uninstall"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert not (ws / ".rk" / "profile.json").exists()
