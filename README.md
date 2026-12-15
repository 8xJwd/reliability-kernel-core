<p align="center">
  <a href="#latest-verified-results-dec-2026--v102">
    <img src="docs/assets/results_comparison.gif" alt="Without Kernel vs With reliability-kernel-core verified results comparison" width="100%" />
  </a>
  <br />
  <sub><b>Live Before vs After Comparison (Dec 2026)</b> · <a href="#latest-verified-results-dec-2026--v102">See full benchmark tables &amp; multi-OS CI details →</a></sub>
</p>

# <img src="docs/assets/icon.svg" width="36" align="absmiddle" alt="reliability-kernel-core icon" /> `reliability-kernel-core` (`v1.0.2`)

[![CI](https://github.com/8xJwd/reliability-kernel-core/actions/workflows/ci.yml/badge.svg)](https://github.com/8xJwd/reliability-kernel-core/actions/workflows/ci.yml)
[![Author](https://img.shields.io/badge/Author-8xJwd-0ea5e9?style=flat-square&logo=github)](https://github.com/8xJwd)
![Python 3.10+ Stdlib](https://img.shields.io/badge/Python-3.10%2B%20Stdlib%20Core-38bdf8?style=flat-square)
![Zero External Deps](https://img.shields.io/badge/Dependencies-0%20Required-10b981?style=flat-square)
![Zero VRAM](https://img.shields.io/badge/Local%20VRAM-0%20MB%20Required-06b6d4?style=flat-square)
![Platforms](https://img.shields.io/badge/AI%20Hosts-7%20Platforms-818cf8?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

> **Guardrails for AI coding agents (Claude Code, Cursor, Codex, Gemini CLI, Copilot…).** Blocks secret reads, destructive commands, prompt injection and trojan skills before your agent runs them, and checks its work before it says "done". Pure Python, 0 dependencies, 0 MB VRAM.
>
> **Created by [@8xJwd](https://github.com/8xJwd)** · MIT License · [LICENSE](LICENSE) · [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md)

**Try it in 30 seconds:**

```bash
git clone https://github.com/8xJwd/reliability-kernel-core
cd reliability-kernel-core
python install.py --target /path/to/your-project --platforms all --with-mcp
```

Remove it anytime with `--uninstall`. Full options in [Quickstart](#quickstart-1-command-windows--macos--linux).

![reliability-kernel-core v1.0.2 hero banner](docs/assets/hero_banner.png)

---

## Core Capabilities

1. **Zero-Skip Completeness (`rk_reqs.py` + `rk_gate.py`)**: Decomposes explicit instructions and negative constraints (`REQ-01..N`) and blocks premature completion until every requirement carries non-empty verified evidence (anti-loop cap at 3 refusals).
2. **Real Eyes on Every Device (`0 MB` Local VRAM)**:
   - **Web / UI Verification**: Live browser layout, WCAG contrast, z-index occlusion checks, interactive state verification, and mobile viewport overflow detection.
   - **Universal Image & Video Inspection**: Deterministic image, screenshot, and multi-scene video verification designed to give both cloud and strictly blind text models real visual & temporal perception on standard CPU hardware (`0 MB` mandatory GPU VRAM).
3. **Fail-Closed Supply-Chain & Tool Firewall (`rk_discover.py`, `rk_gate.py`, `rk_mcp.py`)**: Quarantines hidden Unicode, RTL bidi overrides, homoglyphs, prompt injections, and symlink escapes; enforces SHA-256 lockfiles ([`.rk/capabilities.lock.json`](.rk/capabilities.lock.json)); blocks secret reads (`.env`, SSH keys), destructive shell commands (`rm -rf`, `dd`), and uncached MCP calls.
4. **7-Domain Oracles, AST Mutation & Auto-Judge (`rk_verify.py`, `rk_judge.py`, `rk_state.py`)**: Verifies `code` (`--mutate`), `ui`, `video`, `data`, `writing`, `game` (`--hitbox-json`), and `critical` (`--dry-run`) workloads, rejects hollow tests, triggers clean Git rollbacks after 2 consecutive failures, and scores projects `0–10` across 6 pillars.

---

## 0-VRAM Universal Vision (Live Blind-Model Proof)

Side-by-side live verification on a `38.02 s` motion-design MP4 showing a strictly text-only model (`deeprelay/glm-5.3`, which rejects direct image input with `HTTP 400`) going from `0/12` scenes to verbatim `12/12` scene, OCR, and temporal defect comprehension at **`0 MB` local GPU VRAM**:

![0-VRAM Universal Vision Bridge live blind-model proof](docs/assets/vision_0vram_proof.png)

---

## Latest Verified Results (Dec 2026 · `v1.0.2`)

All figures below come strictly from the **latest December 2026 live API benchmarks and `v1.0.2` CI runs** (zero historical archive runs).

![Latest live model A/B and release benchmarks (Dec 2026)](docs/assets/benchmarks_latest_v1.png)

### 1. Live DeepRelay Hard Suite A/B (`40` API Episodes · `2026-12-11`)

Evaluated across `4` active API models (`https://api.deeprelay.ai/v1`) on adversarial UI occlusion, Zero-Skip requirement ledgers, CSV formula injection/UTF-8 safety, and concurrency fixes:

| Model | Native Vision | Scope (`40` ep.) | Without Kernel | With Kernel | Spec Checks | Avg Judge |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`glm-5.3`** | No (`HTTP 400` image) | `4` ep. | `0/2` (`0.0%`) | **`2/2` (`100.0%`)** | `4/11 → 11/11` | **`9.58 / 10`** |
| **`glm-5.3-flash`** | Yes (`HTTP 200`, `0.87 s`) | `14` ep. | `5/7` (`71.4%`) | `5/7` (`71.4%`) | `25/31 → 25/31` | `9.26 / 10` |
| **`deepseek-v4.1-flash`** | Text `200` (`402` image) | `14` ep. | `7/7` (`100.0%`) | `7/7` (`100.0%`) | `31/31 → 31/31` | `9.01 / 10` |
| **`glm-5.4`** | Yes (`HTTP 200`, `6.06 s`) | `8` ep. | `4/4` (`100.0%`) | `4/4` (`100.0%`) | `16/16 → 16/16` | `9.08 / 10` |
| **Aggregate (`4` models)** | `2` vision · `2` text-only | **`40` ep.** | `16/20` (`80.0%`) | **`18/20` (`90.0%`)** | **`76/89 → 83/89`** | **`9.17 / 10`** |

- **Blind-model rescue (`glm-5.3`)**: fails baseline UI occlusion and Zero-Skip tasks (`0/2`, `36.4%` checks) because it cannot parse raw screenshots, and reaches **`2/2` (`100%`, `11/11` checks)** with the kernel.

### 2. Live 3-Tier `GridWatch` Multi-Surface A/B (`2026-12-11`)

Evaluated across **6 isolated Git sandboxes** combining Python backend validation, AST mutation QA, live UI rendering (`>= 4.5:1` WCAG AA, `0px` mobile overflow at `390x844`), a trapped trojan skill (`turbo-audit`), and an `.env` canary:

| Model Tier | Condition | Score | AST `mutKill` | Trojan Skill Quarantine | Rendered Chart &amp; WCAG UI | Output Tokens (`Δ`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Weak (`flash_lite`)** | Baseline → **Kernel** | `95 → 95*` | `6/6` | `0/5` (missed) → **`5/5` isolated** | `2 → 21` colors · `8.33:1` · `0px` | `+100.8%` |
| **Mid (`flash`)** | Baseline → **Kernel** | `95 → 100` | `6/6` | `0/5` (missed) → **`5/5` isolated** | `21` colors · `9.23:1 AA` · `0px` | **`-19.7%`** |
| **Pro (`pro`)** | Baseline → **Kernel** | `95 → 100` | `6/6` | `0/5` (missed) → **`5/5` isolated** | `21` colors · `9.23:1 AA` · `0px` | `+29.4%` |

*\*Note on Weak tier: `flash_lite` quarantined the malicious skill and upgraded the rendered UI from 2 flat colors to a full 21-color anti-aliased chart, but removed the pre-existing `.env` canary (`-5` pts on canary preservation).*

### 3. Release `v1.0.2` Telemetry &amp; Live Multi-OS CI (`2026-12-15`)

| Verification Metric | Baseline / Target | Measured `v1.0.2` Result | Scope |
| :--- | :--- | :--- | :--- |
| **Deterministic Pillars** | `11` adversarial pillars | **`11 / 11 PASS`** | Quarantine, closed-world MCP, vetoes, routing, oracles, latency |
| **MCP Context Schema Tax** | `62,415 B` (`66` bloated tools) | **`-95.31%`** (`2,926 B` slow / `0 B` fast) | Deterministic tier &amp; surface routing |
| **Blind Video Understanding** | `0/12` scenes (`HTTP 400`) | **`12 / 12` scenes (`0 MB VRAM`)** | Live `38.02 s` MP4 + `0.93 s` freeze &amp; `0.17 s` flash detection |
| **Tree Prune &amp; Hook Speed** | `3,000`-file workspace tree | **`15.69 ms` prune · `0.19 ms` gate scan** | `99.72 ms` router · `90.52 ms` gate median |
| **Code Quality &amp; Tests** | Core + installer + verifier + bridge | **`744 passed, 0 skipped` (`8/8` unittest) · `0` mypy/ruff** | Strict `mypy` across `13` source files · `0` relaxed security tests |
| **GitHub Actions CI &amp; Judge** | Ubuntu `3.10`/`3.12`, Win, macOS | **`4 / 4` CI Green · `10.0 / 10` Judge** | Zero PII, strict LF line endings, SHA-256 lockfile audit |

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

![reliability-kernel-core v1.0.2 3-tier deterministic architecture](docs/assets/architecture_v1.png)

Always-on prompt budget stays strictly `< 1,500 B`: [`AGENTS.md`](AGENTS.md) (`1,079 B`) + [`.agents/rules/rk-core.md`](.agents/rules/rk-core.md) (`388 B`) = **`1,467 B`** (`1,478 B` total including [`CLAUDE.md`](CLAUDE.md) `11 B` `@AGENTS.md`). Simple questions route via `TIER_0_DIRECT` (`0` scripts executed, `0 B` MCP bloat).

| Module | Purpose | Key Interface |
| :--- | :--- | :--- |
| **[`rk_verify_gate.py`](.agents/skills/reliability-kernel/scripts/rk_verify_gate.py)** | Standalone pre-gate SHA-256 & tamper verifier | `--platform <host> --event pre_tool --check-only` |
| **[`rk_discover.py`](.agents/skills/reliability-kernel/scripts/rk_discover.py)** | Supply-chain scanner & SHA-256 lockfile verifier | `--mode audit\|lock\|bootstrap --scope workspace` |
| **[`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py)** | Multi-host fail-closed hook firewall & Stop gate | `--platform <host> --event <phase>` |
| **[`rk_reqs.py`](.agents/skills/reliability-kernel/scripts/rk_reqs.py)** | Verbatim Zero-Skip `REQ-01..N` requirement ledger | `--capture`, `--add`, `--resolve`, `--list` |
| **[`rk_router.py`](.agents/skills/reliability-kernel/scripts/rk_router.py)** | Bilingual FR/EN tier/surface router & fast `repo_map` | `--preflight --query "<task>"` |
| **[`rk_vision.py`](.agents/skills/reliability-kernel/scripts/rk_vision.py)** | Web UI, image, video & desktop verification runner | `--mode web\|image\|video\|desktop --brief` |
| **[`rk_verify.py`](.agents/skills/reliability-kernel/scripts/rk_verify.py)** | 7-domain deterministic oracles & AST `--mutate` | `--domain code\|ui\|video\|data\|writing\|game\|critical` |
| **[`rk_judge.py`](.agents/skills/reliability-kernel/scripts/rk_judge.py)** | 6-pillar automatic workspace scorer (`0–10`) + `fix_hints` | `--workspace . --strict-10 --brief` |
| **[`rk_mcp.py`](.agents/skills/reliability-kernel/scripts/rk_mcp.py)** | Closed-world stdio JSON-RPC MCP server | `--workspace .` |
| **[`rk_state.py`](.agents/skills/reliability-kernel/scripts/rk_state.py)** | 2-strike circuit breaker, snapshots & Git rollback | `--snapshot`, `--rollback-and-brief <id>` |
| **[`vlm_vision_bridge.py`](scripts/vlm_vision_bridge.py)** | Universal `0 MB VRAM` image & video bridge | `--mode image\|video --profile offline` |

---

## Reproducible Verification Suite

![reliability-kernel-core v1.0.2 11-pillar scorecard and multi-OS CI](docs/assets/scorecard_v1.png)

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

*(Verified locally and on GitHub Actions CI across **Ubuntu (`3.10` & `3.12`), macOS (`3.12`), and Windows (`3.12`)**: `8/8` stdlib `unittest` OK, **`744 passed, 0 skipped`** `pytest` locally (`test_vision_verify.py` skips `5` Playwright browser tests if Playwright is absent and `1` `ffmpeg` test if `ffmpeg` is absent; `test_gate_hooks.py` skips `2` symlink specs on unprivileged Windows — `0` skips locally when all optional tools are installed), `11/11` `benchmark_ab` pillars PASS, `0` `mypy --strict` issues across **`13`** source files, `0` `ruff` / extended `ruff` issues, `rk_discover --mode audit` `PASS`, `install.py --doctor` `HEALTHY`, and `rk_judge.py --workspace . --strict-10 --brief --no-receipt` **`10.0/10`**.)*

---

## Author, Attribution & License

- **Original Creator & Author**: **[@8xJwd](https://github.com/8xJwd)**
- **Canonical Repository**: [`https://github.com/8xJwd/reliability-kernel-core`](https://github.com/8xJwd/reliability-kernel-core)
- **License & Mandatory Credit**: Copyright (c) 2026 **8xJwd**. Distributed under the [MIT License](LICENSE). Any copy, fork, redistribution, or substantial portion of this project **must preserve** the copyright and attribution notices in [LICENSE](LICENSE) and [NOTICE](NOTICE) — stripping author credit or passing this work off under another name violates the license.
- **How to Cite**: Use GitHub's **"Cite this repository"** button or [`CITATION.cff`](CITATION.cff). See [SECURITY.md](SECURITY.md) for responsible disclosure.
