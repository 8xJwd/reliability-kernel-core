# <img src="docs/assets/icon.svg" width="36" align="absmiddle" alt="reliability-kernel-core icon" /> `reliability-kernel-core` (`v1.0.0`)

[![CI](https://github.com/8xJwd/reliability-kernel-core/actions/workflows/ci.yml/badge.svg)](https://github.com/8xJwd/reliability-kernel-core/actions/workflows/ci.yml)
[![Author](https://img.shields.io/badge/Author-8xJwd-0ea5e9?style=flat-square&logo=github)](https://github.com/8xJwd)
![Python 3.10+ Stdlib](https://img.shields.io/badge/Python-3.10%2B%20Stdlib%20Core-38bdf8?style=flat-square)
![Zero External Deps](https://img.shields.io/badge/Dependencies-0%20Required-10b981?style=flat-square)
![AST Grounded](https://img.shields.io/badge/Anti--Hallucination-AST%20%26%20Receipts-06b6d4?style=flat-square)
![Platforms](https://img.shields.io/badge/AI%20Hosts-7%20Platforms-818cf8?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

> **Anti-hallucination guardrails, surgical token-cost reduction, and fail-closed security for AI coding agents (Claude Code, Cursor, Codex, Gemini CLI, Copilot, OpenHands, Antigravity).** Catches invented imports, wrong keyword arguments, broken HTML DOM bindings, out-of-bounds line citations, fake `"tests passed"` / `"verified responsive"` claims, secret reads, and destructive shell commands before your agent ships them. **Pure Python stdlib, 0 dependencies.**
>
> **Created by [@8xJwd](https://github.com/8xJwd)** · MIT License · [LICENSE](LICENSE) · [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md)

**Try it in 30 seconds:**

```bash
git clone https://github.com/8xJwd/reliability-kernel-core
cd reliability-kernel-core
python install.py --target /path/to/your-project --platforms all --with-mcp
```

Remove it anytime with `--uninstall`. Full options in [Quickstart](#quickstart-1-command-windows--macos--linux).

---

## Core Capabilities (`v1.0.0`)

1. **Deterministic Multi-Language Anti-Hallucination Engine ([`rk_ground.py`](.agents/skills/reliability-kernel/scripts/rk_ground.py))**:
   - **Code & Dependency Grounding (`--check-code --diff`)**: Validates Python AST syntax, relative/local module resolution, declared packages (`--strict-deps`), exported attributes, exact function signatures/keyword arguments with `difflib` suggestions, JS/TS relative imports **and named ES exports**, Go local `go.mod` packages, Rust non-inline `mod` + `use crate::` symbols, and **HTML↔JS DOM cross-grounding** (missing local assets, `<style>` CSS brace balance, and broken `getElementById`/`querySelector('#id')` targets).
   - **Claim & Fresh-Receipt Grounding (`--check-claim --require-receipt`)**: Verifies cited file paths, `file.py:symbol`, `file.py#L10-L20` line ranges, `argparse` `--flags` (`--check-cli`), and blocks unbacked verification claims (`"tests passed"`, `"verified responsive"`, `"no horizontal overflow"`) when `.rk/last_verify.json` is missing, failing, or stale after subsequent source edits.
2. **Surgical AST Context Slicer & Cost-First Hooks ([`rk_context.py`](.agents/skills/reliability-kernel/scripts/rk_context.py))**:
   - Replaces blind full-file reads with an incremental cached AST/HTML symbol index (`.rk/symbol_index.json`), budgeted task-ranked outlines (`--map --query "..." --budget 900`: **`374 / 45,378` tokens, `-99.18%`**), git-diff symbol slicing (`--changed`), exact symbol extraction (`--slice rk_gate.py:_strip_git_commit_msg`: **`332 / 42,989` tokens, `-99.23%`**), cumulative `.rk/cost_telemetry.json` tracking, automatic `[RK-COST]` unbounded-read nudges (`> 250` lines), and opt-in hard enforcement (`RK_STRICT_SLICE=1`).
   - **Resilient 3-tier patch applier** (`rk_context.apply_search_replace_blocks`): applies `SEARCH/REPLACE` repairs via `exact` → `whitespace_normalized` → unique `fuzzy_anchor` (`>= 0.88`) matching, so small indentation drift no longer silently drops a fix.
3. **Fail-Closed Firewall, 3 Lean Oracles & 5-Pillar Judge**:
   - Standalone pre-tool hash verifier ([`rk_verify_gate.py`](.agents/skills/reliability-kernel/scripts/rk_verify_gate.py)) + multi-host firewall ([`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py)) blocking `.env` reads, `~user` crashes/escapes, inline code bypasses, history-destroying `git`, SSRF, kernel tampering, and prompt injections ([`rk_discover.py`](.agents/skills/reliability-kernel/scripts/rk_discover.py)).
   - Three focused verification domains ([`rk_verify.py`](.agents/skills/reliability-kernel/scripts/rk_verify.py)): **`code`** (`pytest`/`mypy`/`ruff`/AST `--mutate`), **`ui`** (HTML/CSS/JS/DOM + duplicate IDs + optional headless Playwright **`--runtime`** oracle at `0 MB VRAM`, opt-in Stop via `RK_STOP_UI_RUNTIME=1`), and **`critical`** (secret scan + destructive diff + lockfile audit), scored `0–10` across **5 strict pillars** ([`rk_judge.py`](.agents/skills/reliability-kernel/scripts/rk_judge.py)).
   - **Low-friction `FAST_PATH`**: Analytical/review questions classify directly as `FAST_PATH` so Zero-Skip tracking (`rk_reqs.py`) does not nag on simple questions.
4. **Hybrid Visual Perception (lean by default)**:
   - `rk_verify.py --domain ui --runtime` only **blocks objective failures** (JS/WebGL errors, `gl.getError()`, blank or empty canvas, horizontal overflow, dead controls, WCAG contrast `< 3:1`). Framing and layout-structure checks are non-blocking warnings unless you opt in with **`--strict-ui`**.
   - A 0-VRAM **`scene_map`** (top/mid/bottom luminance, dark/bright subject ratios) flags unlit or black subjects on bright backdrops, and **`--capture <dir>`** saves rendered viewport PNGs so a multimodal host agent (or an optional vision critic) can inspect the real render.

---

## Architecture (`894 B` Always-On Core)

```mermaid
flowchart LR
    Q["User Prompt"] --> R["rk_router.py (code | ui | critical | FAST_PATH)"]
    R -->|FAST_PATH| D["Direct Reply (0 scripts)"]
    R -->|SLOW_PATH| C["rk_context.py (--map / --slice / --changed)"]
    C --> E["Edit Target Symbols"]
    E --> PT["rk_gate.py post_tool ([RK-COST] / [RK-GROUND])"]
    PT --> G["rk_ground.py (--check-code / --check-claim)"]
    G --> V["rk_verify.py (--domain code | ui | critical)"]
    V --> J["rk_judge.py (5 pillars · 10.0/10)"]
    Pre["PreTool Hooks"] --> VG["rk_verify_gate.py (SHA-256)"] --> FG["rk_gate.py (Fail-Closed)"]
```

Always-on prompt tax is **`894 B`** ([`AGENTS.md`](AGENTS.md) `561 B` + [`.agents/rules/rk-core.md`](.agents/rules/rk-core.md) `333 B`), paired with a **`1,441 B`** [`SKILL.md`](.agents/skills/reliability-kernel/SKILL.md).

---

## Verified Telemetry (`v1.0.0`)

| Metric | Result | Scope |
| :--- | :--- | :--- |
| **AST Repo Map Cut** | **`374 / 45,378` tokens (`-99.18%`)** | `rk_context.py --map --query "inline code" --budget 900` |
| **Surgical Symbol Slice Cut** | **`332 / 42,989` tokens (`-99.23%`)** | `rk_context.py --slice ...rk_gate.py:_strip_git_commit_msg` |
| **Repo Code Grounding** | **`GROUND_PASS · 0 hallucinations` (`291` checks)** | `rk_ground.py --check-code --brief` |
| **Always-On Instruction Tax** | **`894 B`** (`AGENTS.md` + `rk-core.md`) | Strictly `<= 900 B` |
| **Adversarial & Regression Suite** | **`859 passed, 0 failed, 0 skipped`** (`pytest`) | Plus `8/8` stdlib `unittest`, `11/11` `benchmark_ab` pillars |
| **Static Types & Linting** | **`0` `mypy --strict` · `0` `ruff` errors** | Strict checks across `13` core stdlib Python files & tests |
| **Self-Judgment & Lockfile** | **`10.0 / 10` (`5` pillars) · `PASS` lockfile audit** | `rk_judge.py --strict-10` & `rk_discover.py --mode audit` |

## Live A/B Stability Proof (3 independent runs per arm)

Same prompts, same files, no spoon-fed specs. Generator: `deepseek-v4.1-flash`. Every final render scored by a **blind** vision judge (`glm-5.3-flash`). The kernel arm used `rk_context` slices, `rk_verify --runtime --capture`, the 3-tier patcher, an optional vision critic (its cost is included below), and automatic rollback when a patch made things worse.

| Task | Without kernel | With kernel | Result |
| :--- | :--- | :--- | :--- |
| **Multi-file code** (`settlement/processor.py`) | `3/3` pytest · `8,937` input tok · `$0.000690` | `3/3` pytest · **`979` input tok** · **`$0.000191`** | **`-89%` input tokens, `-72%` cost**, `0` hallucinations |
| **Product landing page** (unreleased phone, specs only in `specs/`) | **`1/3`** visual pass (`6 · 8 · 5`/10) · live price math `2/3` | **`3/3`** visual pass (**`8 · 8 · 8`**/10) · live price math **`3/3`** | Vision critic caught a rear camera drawn on the front screen; patched to `8/10` |
| **Hand-rolled 3D château** (no 3D library) | `2/3` pass (avg `5.0`/10) | `2/3` pass (avg `5.3`/10) | One JS crash auto-fixed (`1` → `8`/10), one broken patch rolled back; one run stayed broken |

![3-run smartphone stability matrix](docs/assets/stability_smartphone_3runs.png)

<details>
<summary>3D château matrix (honest: no clear win on raw hand-written 3D)</summary>

![3-run 3D chateau stability matrix](docs/assets/stability_chateau3d_3runs.png)

</details>

## Scope & Honest Trade-offs

- **Application-level guardrails (not an OS sandbox):** `rk_gate.py` blocks dangerous commands, secret reads, and prompt injections as strong defense-in-depth, but complements rather than replaces OS/container isolation.
- **Highest ROI on multi-file codebases:** Measured live savings are **`-71%` to `-85%` input tokens** and **`0` citation/import hallucinations** on multi-file repos. Single-file greenfield creative tasks benefit mainly from structured rubrics and runtime checks rather than token compression.
- **Visual judgement limits:** Deterministic 0-VRAM checks catch crashes, blank canvases, overflow, contrast and dead controls, but cannot tell whether a 3D model is upside down or aesthetically good. For that, inspect the `--capture` PNGs with a multimodal agent. Raw hand-written 3D on small models stays variable.
- **Optional environment flags:** Core stays 100% Python stdlib (`0` required deps, `0 MB VRAM`). Pass `--runtime` (requires optional `playwright`) for headless DOM/layout/WCAG/canvas checks, `--strict-ui` for framing/structure hard gates, `--capture <dir>` to save renders, set `RK_STOP_UI_RUNTIME=1` to run it automatically on Stop, and set `RK_STRICT_SLICE=1` to block unsliced reads of files `> 250` lines.
- **Language depth:** Deepest AST grounding is Python; JS/TS validates relative imports and named ES exports; Go checks local `go.mod` packages; Rust checks `mod` declarations and `use crate::` symbols; HTML cross-grounds DOM IDs, local assets, and `<style>` braces.

---

## Quickstart (1 Command, Windows / macOS / Linux)

```bash
# Install across all 7 AI platforms + closed-world stdio MCP (5 tools)
python install.py --target /path/to/your-project --platforms all --with-mcp

# Check tools & SHA-256 lockfile health
python install.py --target /path/to/your-project --doctor

# Status, upgrade, or complete reversible uninstall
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

## Modules (`11` Stdlib Kernel Scripts)

| Module | Purpose | Key CLI |
| :--- | :--- | :--- |
| **[`rk_context.py`](.agents/skills/reliability-kernel/scripts/rk_context.py)** | AST/HTML symbol index, `--map`, `--slice`, `--changed`, telemetry | `--map --query "..." --budget 900 --brief` |
| **[`rk_ground.py`](.agents/skills/reliability-kernel/scripts/rk_ground.py)** | Python AST, JS/TS, HTML DOM/CSS, CLI flags & fresh-receipt checks | `--check-code --diff --brief` |
| **[`rk_verify_gate.py`](.agents/skills/reliability-kernel/scripts/rk_verify_gate.py)** | Standalone pre-tool SHA-256 & lockfile integrity verifier | `--platform <host> --event pre_tool --check-only` |
| **[`rk_discover.py`](.agents/skills/reliability-kernel/scripts/rk_discover.py)** | Supply-chain prompt-injection scanner & SHA-256 lockfile audit | `--mode audit\|lock\|bootstrap --scope workspace` |
| **[`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py)** | Fail-closed multi-host firewall, `[RK-COST]` & `[RK-GROUND]` hooks | `--platform <host> --event <phase>` |
| **[`rk_reqs.py`](.agents/skills/reliability-kernel/scripts/rk_reqs.py)** | Verbatim Zero-Skip `REQ-01..N` requirement ledger | `--capture`, `--add`, `--resolve` |
| **[`rk_router.py`](.agents/skills/reliability-kernel/scripts/rk_router.py)** | Lean 3-domain router (`code`, `ui`, `critical`) + `rk_context` map | `--preflight --query "..." --brief` |
| **[`rk_verify.py`](.agents/skills/reliability-kernel/scripts/rk_verify.py)** | 3-domain deterministic oracles, `scene_map`, render capture & AST `--mutate` | `--domain ui --runtime --capture .rk/visual --brief` |
| **[`rk_judge.py`](.agents/skills/reliability-kernel/scripts/rk_judge.py)** | 5-pillar strict workspace evaluator (`0–10`) + `fix_hints` | `--workspace . --strict-10 --brief` |
| **[`rk_mcp.py`](.agents/skills/reliability-kernel/scripts/rk_mcp.py)** | Closed-world stdio JSON-RPC MCP server (`5` tools, SSRF-safe) | `--workspace .` |
| **[`rk_state.py`](.agents/skills/reliability-kernel/scripts/rk_state.py)** | 2-strike circuit breaker, checkpoints & clean Git rollback | `--rollback-and-brief <id>` |

---

## Reproducible Verification Suite

```bash
python .agents/skills/reliability-kernel/scripts/rk_discover.py --mode audit --scope workspace --workspace .
python install.py --target . --doctor
python .agents/skills/reliability-kernel/scripts/rk_ground.py --check-code --brief
python -m unittest discover -s tests -v
python -m pytest -q tests
python tests/benchmark_ab.py
python -m mypy --strict .agents/skills/reliability-kernel/scripts install.py scripts/install_global_antigravity.py
ruff check .agents/skills/reliability-kernel/scripts tests install.py scripts/install_global_antigravity.py
ruff check --select F,I,B,UP,E4,E7,E9 .agents/skills/reliability-kernel/scripts install.py scripts/install_global_antigravity.py tests
python .agents/skills/reliability-kernel/scripts/rk_verify.py --domain code --brief --no-receipt
python .agents/skills/reliability-kernel/scripts/rk_judge.py --workspace . --strict-10 --brief --no-receipt
```

---

## Author, Attribution & License

- **Original Creator & Author**: **[@8xJwd](https://github.com/8xJwd)**
- **Canonical Repository**: [`https://github.com/8xJwd/reliability-kernel-core`](https://github.com/8xJwd/reliability-kernel-core)
- **License & Mandatory Credit**: Copyright (c) 2026 **8xJwd**. Distributed under the [MIT License](LICENSE). Any copy, fork, redistribution, or substantial portion of this project **must preserve** the copyright and attribution notices in [LICENSE](LICENSE) and [NOTICE](NOTICE).
- **How to Cite**: Use [`CITATION.cff`](CITATION.cff) and see [SECURITY.md](SECURITY.md) for responsible disclosure.
