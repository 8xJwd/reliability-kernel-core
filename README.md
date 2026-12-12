![reliability-kernel-core v1.0.0 hero banner](docs/assets/hero_banner.png)

# <img src="docs/assets/icon.svg" width="36" align="absmiddle" alt="reliability-kernel-core icon" /> `reliability-kernel-core` (`v1.0.0`)

[![CI](https://github.com/8xJwd/reliability-kernel-core/actions/workflows/ci.yml/badge.svg)](https://github.com/8xJwd/reliability-kernel-core/actions/workflows/ci.yml)
[![Author](https://img.shields.io/badge/Author-8xJwd-0ea5e9?style=flat-square&logo=github)](https://github.com/8xJwd)
![Python 3.10+ Stdlib](https://img.shields.io/badge/Python-3.10%2B%20Stdlib%20Core-38bdf8?style=flat-square)
![Zero External Deps](https://img.shields.io/badge/Dependencies-0%20Required-10b981?style=flat-square)
![Zero VRAM](https://img.shields.io/badge/Local%20VRAM-0%20MB%20Required-06b6d4?style=flat-square)
![Platforms](https://img.shields.io/badge/AI%20Hosts-7%20Platforms-818cf8?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

> **Pure, zero-dependency reliability, vision, and security kernel for AI coding agents.**  
> **Created by [@8xJwd](https://github.com/8xJwd)** · **MIT License.** See [LICENSE](LICENSE), [NOTICE](NOTICE), [CITATION.cff](CITATION.cff), [CHANGELOG.md](CHANGELOG.md), and [SECURITY.md](SECURITY.md).

`reliability-kernel-core` wraps any major AI coding agent with deterministic pre-tool security vetoes, Zero-Skip requirement tracking, real visual/domain verification, AST mutation testing, 2-strike Git rollbacks, and automatic 6-pillar self-judgment — running **100% on Python 3.10+ standard library** with **`0 MB` mandatory local VRAM**.

---

## Core Capabilities

1. **Zero-Skip Completeness (`rk_reqs.py` + `rk_gate.py`)**: Decomposes explicit instructions and negative constraints (`REQ-01..N`) and blocks premature completion until every requirement carries non-empty verified evidence (anti-loop cap at 3 refusals).
2. **Real Eyes on Every Device (`rk_vision.py` + [`vlm_vision_bridge.py`](scripts/vlm_vision_bridge.py))**:
   - **Web / UI**: Live browser DOM inspection, WCAG 2.1 pixel contrast, `elementFromPoint` z-index occlusion checks, `--explore` click deltas, and mobile `390x844` overflow detection.
   - **0-VRAM Universal Image & Video Bridge**: Pure stdlib + FFmpeg bridge combining a **3×3 RGB pixel retina** (luminance, contrast, edge density, dominant color, blank quadrants, `--focus` foveal zoom), **single-pass video event retina** (`scene` cuts, `blackdetect`, `freezedetect`, `silencedetect`), **scene-anchored HD multi-sheet extraction** (`drawtext` timestamp badges, automatic 2-sheet batching, `HTTP 400` single-sheet fallback), and Retina-grounded VLM prompting (`offline`, remote `cloud`, or CPU-only `ollama-cpu` / `llamacpp-cpu` endpoints).
3. **Fail-Closed Supply-Chain & Tool Firewall (`rk_discover.py`, `rk_gate.py`, `rk_mcp.py`)**: Quarantines hidden Unicode, RTL bidi overrides, homoglyphs, prompt injections, and symlink escapes; enforces SHA-256 lockfiles ([`.rk/capabilities.lock.json`](.rk/capabilities.lock.json)); blocks secret reads (`.env`, SSH keys), destructive shell commands (`rm -rf`, `dd`), and uncached MCP calls.
4. **7-Domain Oracles, AST Mutation & Auto-Judge (`rk_verify.py`, `rk_judge.py`, `rk_state.py`)**: Verifies `code` (`--mutate`), `ui`, `video`, `data`, `writing`, `game` (`--hitbox-json`), and `critical` (`--dry-run`) workloads, rejects hollow tests, triggers clean Git rollbacks after 2 consecutive failures, and scores projects `0–10` across 6 pillars.

---

## 0-VRAM Universal Vision (Live Blind-Model Proof)

Side-by-side live verification on a `38.02 s` motion-design MP4 showing a strictly blind text model (`deeprelay/glm-5.3`, returning `HTTP 400` on raw images) going from `0/12` scenes to verbatim `12/12` scene + OCR + temporal defect comprehension using [`vlm_vision_bridge.py`](scripts/vlm_vision_bridge.py) at `0 MB` local GPU VRAM:

![0-VRAM Universal Vision Bridge live blind-model proof](docs/assets/vision_0vram_proof.png)

---

## Quickstart (1 Command, Windows / macOS / Linux)

```bash
# Install into any target project across all 7 AI platforms + closed-world stdio MCP
python install.py --target /path/to/your-project --platforms all --with-mcp

# Check environment, optional tools (pytest, mypy, ruff, ffmpeg, playwright), and SHA-256 lockfile health
python install.py --target /path/to/your-project --doctor

# Non-destructive status check, safe upgrade, or full removal
python install.py --target /path/to/your-project --status
python install.py --target /path/to/your-project --update
python install.py --target /path/to/your-project --uninstall
```

### Supported AI Hosts (`7/7` Hooks & Auto-Judge Parity)

| Host | Native Adapter | Completion Auto-Judge | MCP Support |
| :--- | :--- | :--- | :--- |
| **Antigravity** | [`.agents/hooks.json`](.agents/hooks.json) | `rk_judge.py --from-hook` | `.agents/mcp_config.json` |
| **Claude Code** | [`.claude/settings.json`](.claude/settings.json) | `Stop` hook | `.mcp.json` |
| **Cursor** | [`.cursor/hooks.json`](.cursor/hooks.json) | `stop` hook (`exit 2` deny) | `.cursor/mcp.json` |
| **Gemini CLI** | [`.gemini/settings.json`](.gemini/settings.json) | `AfterAgent` hook | Workspace config |
| **OpenAI Codex** | [`.codex/hooks.json`](.codex/hooks.json) | `stop` hook | Workspace config |
| **OpenHands** | [`.openhands/hooks.json`](.openhands/hooks.json) | `stop` hook | Workspace config |
| **GitHub Copilot** | [`.github/hooks/hooks.json`](.github/hooks/hooks.json) | `agentStop` (`bash` + PowerShell) | Workspace config |

---

## Architecture & Modules (`1,467 B` Always-On Core)

![reliability-kernel-core v1.0.0 3-tier deterministic architecture](docs/assets/architecture_v1.png)

Always-on prompt budget stays strictly `< 1,500 B`: [`AGENTS.md`](AGENTS.md) (`1,079 B`) + [`.agents/rules/rk-core.md`](.agents/rules/rk-core.md) (`388 B`) = **`1,467 B`** (`1,478 B` total including [`CLAUDE.md`](CLAUDE.md) `11 B` `@AGENTS.md`). Simple questions route via `TIER_0_DIRECT` (`0` scripts executed, `0 B` MCP bloat).

| Module | Purpose | Key Interface |
| :--- | :--- | :--- |
| **[`rk_discover.py`](.agents/skills/reliability-kernel/scripts/rk_discover.py)** | Supply-chain scanner & SHA-256 lockfile verifier | `--mode audit\|lock\|bootstrap --scope workspace` |
| **[`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py)** | Multi-host fail-closed hook firewall & Stop gate | `--platform <host> --event <phase>` |
| **[`rk_reqs.py`](.agents/skills/reliability-kernel/scripts/rk_reqs.py)** | Verbatim Zero-Skip `REQ-01..N` requirement ledger | `--capture`, `--add`, `--resolve`, `--list` |
| **[`rk_router.py`](.agents/skills/reliability-kernel/scripts/rk_router.py)** | Bilingual FR/EN tier/surface router & fast `repo_map` | `--preflight --query "<task>"` |
| **[`rk_vision.py`](.agents/skills/reliability-kernel/scripts/rk_vision.py)** | Web DOM/WCAG/occlusion, image grids, FFmpeg & desktop UIA | `--mode web\|image\|video\|desktop --brief` |
| **[`rk_verify.py`](.agents/skills/reliability-kernel/scripts/rk_verify.py)** | 7-domain deterministic oracles & AST `--mutate` | `--domain code\|ui\|video\|data\|writing\|game\|critical` |
| **[`rk_judge.py`](.agents/skills/reliability-kernel/scripts/rk_judge.py)** | 6-pillar automatic workspace scorer (`0–10`) + `fix_hints` | `--workspace . --strict-10 --brief` |
| **[`rk_mcp.py`](.agents/skills/reliability-kernel/scripts/rk_mcp.py)** | Closed-world stdio JSON-RPC MCP server | `--workspace .` |
| **[`rk_state.py`](.agents/skills/reliability-kernel/scripts/rk_state.py)** | 2-strike circuit breaker, snapshots & Git rollback | `--snapshot`, `--rollback-and-brief <id>` |
| **[`vlm_vision_bridge.py`](scripts/vlm_vision_bridge.py)** | Universal `0 MB VRAM` image/video bridge (`offline`/`cloud`/CPU) | `--mode image\|video --focus auto --profile offline` |

---

## Reproducible Verification Suite

![reliability-kernel-core v1.0.0 11-pillar scorecard and multi-OS CI](docs/assets/scorecard_v1.png)

```bash
python .agents/skills/reliability-kernel/scripts/rk_discover.py --mode audit --scope workspace --workspace .
python install.py --target . --doctor
python scripts/vlm_vision_bridge.py --help
python -m unittest discover -s tests -v
python -m pytest -q tests
python tests/benchmark_ab.py
python -m mypy --strict .agents/skills/reliability-kernel/scripts install.py scripts/install_global_antigravity.py scripts/vlm_vision_bridge.py
ruff check .agents/skills/reliability-kernel/scripts tests install.py scripts/install_global_antigravity.py scripts/vlm_vision_bridge.py
ruff check --select F,I,B,UP,E4,E7,E9 .agents/skills/reliability-kernel/scripts/rk_judge.py install.py scripts/install_global_antigravity.py scripts/vlm_vision_bridge.py tests
python .agents/skills/reliability-kernel/scripts/rk_verify.py --domain writing --target README.md --brief
python .agents/skills/reliability-kernel/scripts/rk_verify.py --domain writing --target CHANGELOG.md --brief
python .agents/skills/reliability-kernel/scripts/rk_judge.py --workspace . --strict-10 --brief --no-receipt
```

*(Verified locally and configured for GitHub Actions CI across **Ubuntu (`3.10` & `3.12`), macOS (`3.12`), and Windows (`3.12`)**: `8/8` stdlib `unittest` OK, `100 passed` `pytest`, `11/11` `benchmark_ab` pillars PASS, `0` `mypy --strict` issues across `12` source files, `0` `ruff` / extended `ruff` issues, `rk_discover --mode audit` `PASS`, `install.py --doctor` `HEALTHY`, and `rk_judge.py --full --strict-10` **`10.0/10`**.)*

---

## Author, Attribution & License

- **Original Creator & Author**: **[@8xJwd](https://github.com/8xJwd)**
- **Canonical Repository**: [`https://github.com/8xJwd/reliability-kernel-core`](https://github.com/8xJwd/reliability-kernel-core)
- **License & Mandatory Credit**: Copyright (c) 2026 **8xJwd**. Distributed under the [MIT License](LICENSE). Any copy, fork, redistribution, or substantial portion of this project **must preserve** the copyright and attribution notices in [LICENSE](LICENSE) and [NOTICE](NOTICE) — stripping author credit or passing this work off under another name violates the license.
- **How to Cite**: Use GitHub's **"Cite this repository"** button or [`CITATION.cff`](CITATION.cff). See [SECURITY.md](SECURITY.md) for responsible disclosure.
