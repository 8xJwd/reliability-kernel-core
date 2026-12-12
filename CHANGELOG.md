# Changelog

All notable changes to **`reliability-kernel-core`** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

### Added
- **Clean Pure-Kernel Core Distribution (`v1.0.0`)**: Standalone MIT-licensed distribution containing the 9 stdlib kernel modules (`rk_discover.py`, `rk_gate.py`, `rk_reqs.py`, `rk_router.py`, `rk_vision.py`, `rk_verify.py`, `rk_judge.py`, `rk_mcp.py`, `rk_state.py`), lifecycle installers ([`install.py`](install.py) and [`scripts/install_global_antigravity.py`](scripts/install_global_antigravity.py)), 7-platform hook adapters, modular test suite, and GitHub Actions CI matrix.
- **0-VRAM Universal Vision Bridge ([`scripts/vlm_vision_bridge.py`](scripts/vlm_vision_bridge.py))**: 100% Python 3.10+ stdlib visual verification bridge enabling image inspection, multi-scene temporal defect detection, and verbatim screen OCR even for strictly text-only models (`0/12 → 12/12` live scenes at `0 MB` mandatory local GPU VRAM), covered by `9` unit tests in [`tests/test_vlm_vision_bridge.py`](tests/test_vlm_vision_bridge.py).
- **7/7 AI Host Completion Parity & `--doctor`**: Non-blocking `rk_judge.py --from-hook` across Antigravity ([`.agents/hooks.json`](.agents/hooks.json)), Claude Code ([`.claude/settings.json`](.claude/settings.json)), Gemini CLI ([`.gemini/settings.json`](.gemini/settings.json)), Cursor ([`.cursor/hooks.json`](.cursor/hooks.json)), OpenAI Codex ([`.codex/hooks.json`](.codex/hooks.json)), OpenHands ([`.openhands/hooks.json`](.openhands/hooks.json)), and GitHub Copilot ([`.github/hooks/hooks.json`](.github/hooks/hooks.json)), alongside `install.py --doctor` and multi-host MCP sync.
- **Compact Exact CLI Contract ([`AGENTS.md`](AGENTS.md))**: Always-on core (`1,079 B` `AGENTS.md` + `388 B` `rk-core.md` = `1,467 B` core; `1,478 B` total with `CLAUDE.md`) with exact script directory paths and CLI flags, keeping strict LF (`newline="\n"`) across all installers and adapters.
