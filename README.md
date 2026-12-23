# <img src="docs/assets/icon.svg" width="36" align="absmiddle" alt="reliability-kernel-core icon" /> `reliability-kernel-core` (`v1.2.4`)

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

## Core Capabilities (`v1.2.4`)

1. **Deterministic Multi-Language Anti-Hallucination Engine ([`rk_ground.py`](.agents/skills/reliability-kernel/scripts/rk_ground.py))**:
   - **Code & Dependency Grounding (`--check-code --diff`)**: Validates Python AST syntax, relative/local module resolution, declared packages (`--strict-deps`), exported attributes, exact function signatures/keyword arguments with `difflib` suggestions, **deep JS/TS grounding** (relative imports, `tsconfig.json`/`jsconfig.json` path aliases like `@/*`, `package.json` `--strict-deps` excluding 44 Node builtins, named ES exports, and exported function **arity checks** handling generics/optional/default/rest params), Go local `go.mod` packages, Rust non-inline `mod` + `use crate::` symbols, and **HTML↔JS DOM cross-grounding** (missing local assets, `<style>` CSS brace balance, and broken `getElementById`/`querySelector('#id')` targets).
   - **Claim & Fresh-Receipt Grounding (`--check-claim --require-receipt`)**: Verifies cited file paths, `file.py:symbol`, `file.py#L10-L20` line ranges, `argparse` `--flags` (`--check-cli`), and blocks unbacked verification claims (`"tests passed"`, `"verified responsive"`, `"no horizontal overflow"`) when `.rk/last_verify.json` is missing, failing, or stale after subsequent source edits.
2. **Surgical AST Context Slicer & Cost-First Hooks ([`rk_context.py`](.agents/skills/reliability-kernel/scripts/rk_context.py))**:
   - Replaces blind full-file reads with an incremental cached AST/HTML symbol index (`.rk/symbol_index.json`), budgeted task-ranked outlines (`--map --query "..." --budget 900`: **`374 / 45,378` tokens, `-99.18%`**), git-diff symbol slicing (`--changed`), exact symbol extraction (`--slice rk_gate.py:_strip_git_commit_msg`: **`332 / 42,989` tokens, `-99.23%`**), **1-hop caller/import discovery (`--callers <symbol>` + MCP `action="callers"`)**, cumulative `.rk/cost_telemetry.json` tracking with one-line multi-model ROI reporting (**`--savings --brief`** across DeepSeek, GPT-4o, Sonnet & Opus), automatic `[RK-COST]` unbounded-read (`> 250` lines) and full-file rewrite nudges, and profile-controlled hard enforcement (`--profile eco` or `RK_STRICT_SLICE=1`).
   - **Resilient 3-tier patch CLI (`--patch <file> --patch-file <path|->`)** (`rk_context.apply_patch_file` / `apply_search_replace_blocks`): applies `SEARCH/REPLACE` blocks via `exact` → `whitespace_normalized` → unique `fuzzy_anchor` (`>= 0.88`) matching and tracks output-token savings automatically.
   - **2-pass surgical error slicing (`rk_context.slice_error_context`)**: extracts only `L±15` around reported JS syntax/runtime line numbers (plus `const` declarations + reassignments for `Assignment to constant variable`, color-helper functions for `NaN`/`addColorStop` failures, and 2D/3D grounding/culling/depth-sort lines first) — slashing repair input from `~9,000` tokens down to `~400–730` tokens.
3. **Fail-Closed Firewall, 3 Lean Oracles & 5-Pillar Judge**:
   - Standalone pre-tool hash verifier ([`rk_verify_gate.py`](.agents/skills/reliability-kernel/scripts/rk_verify_gate.py)) + multi-host firewall ([`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py)) blocking `.env` reads, `~user` crashes/escapes, inline code bypasses, history-destroying `git`, SSRF, kernel tampering, and prompt injections ([`rk_discover.py`](.agents/skills/reliability-kernel/scripts/rk_discover.py)).
   - Three focused verification domains ([`rk_verify.py`](.agents/skills/reliability-kernel/scripts/rk_verify.py)): **`code`** (`pytest`/`mypy`/`ruff`/AST `--mutate`), **`ui`** (HTML/CSS/JS/DOM + duplicate IDs + optional headless Playwright **`--runtime`** oracle at `0 MB VRAM`, opt-in Stop via `RK_STOP_UI_RUNTIME=1`), and **`critical`** (secret scan + destructive diff + lockfile audit), scored `0–10` across **5 strict pillars** ([`rk_judge.py`](.agents/skills/reliability-kernel/scripts/rk_judge.py)).
   - **Low-friction `FAST_PATH`**: Analytical, review, and FR/EN ROI/cost/opinion questions classify directly as `FAST_PATH` so Zero-Skip tracking (`rk_reqs.py`) does not nag on simple questions.
   - **ROI Profiles (`--profile eco | balanced | strict`) & tamper-locked `.rk/profile.json`**: `install.py --profile eco` enforces strict bounded slicing with inline symbol outlines on unbounded reads `> 250` lines; `.rk/profile.json` is SHA-locked inside `INTEGRITY_LOCK_PATTERNS` and reported by `--doctor` / `--status`.
   - **Locked verifiable contract (`.rk/contract.json` + `.rk/SPEC.md`)**: `rk_reqs.py --set-contract` writes a strict JSON contract (`allowed_paths`, `forbidden_paths`, `forbidden_patterns`, `required_symbols`) and auto-generates a compact human-readable `.rk/SPEC.md` (`<= 35` lines). Both files are tamper-locked by `rk_gate.py` and deterministically enforced against `git status`, regex patterns, and AST symbols before completion.
4. **Hybrid Visual Perception (lean by default, `$0` VLM)**:
   - `rk_verify.py --domain ui --runtime` only **blocks objective failures** (JS/WebGL errors with extracted `stack` line/column numbers, `gl.getError()`, blank or empty canvas, horizontal overflow, dead controls, WCAG contrast `< 3:1` with gradient `background-clip: text` support). Framing and layout-structure checks are non-blocking warnings unless you opt in with **`--strict-ui`**.
   - A 0-VRAM **`scene_map`** (top/mid/bottom luminance, dark/bright subject ratios) plus **`bot_luma < 12`**, **`lower_vert_cut_pct`**, **`flat_mid_slab_pct`** (with automatic hard-fail when `>= 25.0%` and `mid_edge_pct < 3.0%` indicating a missing subject), **`mid_blown_white_pct`** (`>= 6.0%`), **`top_border_crop_pct`** (`>= 2.0%`), and **`zfight_stripe_pct`** (`>= 1.2%`) detectors flag unlit subjects, blown-out roofs, cropped spires, coplanar striping, and occluded bands at `$0` VLM cost. Includes a **WebGL compositor screenshot fallback** when `toDataURL()` returns a blank buffer without `preserveDrawingBuffer: true`, and **`--capture <dir>`** saves rendered viewport PNGs for inspection.
   - **Photographic WebGL 3D reliability (`0 B` always-on tax)**: ships an on-demand verified pure-WebGL starter ([`references/webgl-mini.md`](.agents/skills/reliability-kernel/references/webgl-mini.md)) exposed via `rk_router.py` `reference_hint` on 3D/WebGL queries — HiDPI DPR resizing, directional sun-key + rim + waterline contact AO shading, Fresnel reflective circular water disc fading into `uHorizonCol`, heroic 3/4 framing, foreground showcase placement, static checks in `rk_verify.py` catching transposed column-major `mul()` and scalar-interleaved VBO stride bugs, 3-reversal `zfight_stripe_pct` calibration, and anti-crash error slicing (`-26..+10` lookback + `is not defined` declaration finder + no-op/`=======`/prefix patch guards) in `rk_context.py`.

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

## Verified Telemetry (`v1.2.4`)

| Metric | Result | Scope |
| :--- | :--- | :--- |
| **AST Repo Map Cut** | **`374 / 45,378` tokens (`-99.18%`)** | `rk_context.py --map --query "inline code" --budget 900` |
| **Surgical Symbol Slice Cut** | **`332 / 42,989` tokens (`-99.23%`)** | `rk_context.py --slice ...rk_gate.py:_strip_git_commit_msg` |
| **Repo Code Grounding** | **`GROUND_PASS · 0 hallucinations` (`296` checks)** | `rk_ground.py --check-code --brief` |
| **Always-On Instruction Tax** | **`894 B`** (`AGENTS.md` + `rk-core.md`) | Strictly `<= 900 B` |
| **Adversarial & Regression Suite** | **`891 passed, 0 failed, 0 skipped`** (`pytest`) | Plus `8/8` stdlib `unittest`, `11/11` `benchmark_ab` pillars |
| **Static Types & Linting** | **`0` `mypy --strict` · `0` `ruff` errors** | Strict checks across `13` core/installer Python files & tests |
| **Self-Judgment & Lockfile** | **`10.0 / 10` (`5` pillars) · `PASS` lockfile audit** | `rk_judge.py --strict-10` & `rk_discover.py --mode audit` |

## Live A/B Proof: Without Kernel vs With Kernel (Every Test)

![v1.2.4 7/7 live A/B scorecard](docs/assets/v12_summary_banner.png)

Same prompts, same files, no spoon-fed specs. Generator: `deeprelay/deepseek-v4.1-flash-1214` (`$0.06/M` in, `$0.24/M` out). Every final visual render scored by a **blind** vision judge (`deeprelay/glm-5.3-flash`). `v1.2.4` upgrades `references/webgl-mini.md` (**`0 B`** always-on tax, **`$0` VLM** by default) with HiDPI DPR scaling, directional sun-key + rim + contact-AO shading, circular Fresnel reflective water faded into `uHorizonCol`, cohesive golden-hour CSS sky, heroic 3/4 framing, and unobstructed foreground composition.

| Test | Without Kernel (Baseline) | With Kernel (`v1.2.4`) | Difference |
| :--- | :--- | :--- | :--- |
| **1. Multi-file Python Refactor** (`--callers` + `--patch`) | `473` lines read · `4,956` in / `5,040` out · `$0.001507` · `18.82s` | **`34` lines read (`-92.8%`)** · **`1,039` in (`-79.0%`)** / **`838` out (`-83.4%`)** · **`$0.000263`** · **`4.89s`** (`3/3` `exact` patches) | **`-82.5%` total cost**, **`3.8×` faster**, `pytest`/`ground` PASS |
| **2. TypeScript Multi-file** (`@/*`, `package.json`, arities) | `132` lines read · `2,315` in / `342` out · `$0.000221` · `15` checks (`0` hall.) | **`27` lines read (`-79.5%`)** · **`925` in (`-60.0%`)** / **`245` out (`-28.4%`)** · **`$0.000114`** · `15` checks (`0` hall.) | **`-48.4%` total cost**, `0` TS hallucinations verified |
| **3. Multi-file Code** (`settlement/processor.py`) | `793` lines read · `8,937` in / `607` out · `$0.000682` · `pytest`/`mypy`/`ruff` PASS | **`40` lines read (`-95.0%`)** · **`1,164` in (`-87.0%`)** / `712` out · **`$0.000241`** · `contract LOCKED ✓` | **`-64.7%` cost**, `4/4` helpers, `0` hallucinations |
| **4. Code Optimization** (`inventory/reconcile.py`, `O(n²) → O(n)`) | `584.4 ms` before → `4.8 ms` (`121.2×`) · `734` lines read · `49` SLOC · `$0.000607` | **`5.8 ms` (`99.9×`)** · **`65` lines read (`-91.1%`)** · **`37` SLOC** · **`$0.000169`** · `contract LOCKED ✓` | **`-72.2%` cost**, `CC 8 → 4`, shorter code matching existing signature |
| **5. Product Landing Page** (`SOLARIS V9 Pro`, 3 runs) | **`1/3`** visual pass (`6 · 8 · 5`/10) · live price math `2/3` | **`3/3`** visual pass (**`8 · 8 · 8`**/10) · live price math **`3/3`** | Fixed rear-camera-on-front-screen bug; **`3/3` reliable math & UI (`-46.1%` USD/PASS)** |
| **6. 3D French Château** (3 runs, pure WebGL, `max_tokens=32k`, `2× Retina`, `v1.2.4`, `0` libs) | `0/3` pass (`4 · 4 · 4`/10) · `15,820` out tok · `$0.003812` (`N/A`/PASS) | **`2/3` pass (`8 · 8 · 4`/10, `gl=0` 3/3)** · `17,292` out tok · `$0.004723` (`$0.007084`/PASS) | **`+2.67/10` score**, `5 → 2` def (`-60%`); `+23.9%` USD/run due to `R2` 2-strikes recovery (`R1`: **`-5.0%`**) |
| **7. 2D Pure-Code Sunset** (3 runs, Canvas 2D, `v4` board) | `1/3` strict pass (`4 · 8 · 3`/10) · `2/3` floating · `$0.001888/run` (`$0.005665/PASS`) | **`2/3` strict pass (`7 · 7 · 5`/10, 1 turn each)** · **`0/3` floating · `0/3` 90° cuts** · **`$0.001343/run`** (`$0.002014/PASS`, **`$0` VLM**) | **`-28.9%` cost/run**, **`-64.4%` USD/PASS**, `vcut=15.0%` on 3/3 |
| **8. 3-Scene 3D WebGL Suite** (`chateau` · `lighthouse` · `pagoda`, `max_tokens=32k`, `2× Retina`, `v1.2.4`, `0` libs) | `0/3` pass (`2 · 2 · 4`/10) · `13` def · `gl=1280` + dark void · `$0.003890/scene` (`N/A`/PASS) | **`3/3` pass (`8 · 8 · 8`/10)** · **`1` def · `0` crashes (`gl=0` 3/3)** · **`$0.003747/scene`** (`$0.003747/PASS`, **`$0` VLM**) | **`+5.33/10` score**, **`-3.7%` cost/scene**, **`-12.3%` out tok** |

### 1. Multi-file Python Refactor (`--callers` + `--patch` — `-82.5%` total cost, `3.8×` faster)

![Multi-file Python refactor callers and patch comparison](docs/assets/v12_refactor_callers_patch.png)

### 2. TypeScript Multi-file Grounding (`@/*`, `package.json`, arities — `-48.4%` total cost)

![TypeScript deep grounding and cost cut comparison](docs/assets/v12_ts_deep_grounding.png)

### 3. Multi-file Code Structure & Context (`settlement/processor.py`)

![Multi-file code comparison without vs with kernel](docs/assets/code_settlement_compare.png)

### 4. Code Optimization & Refactoring (`inventory/reconcile.py`, `O(n²) → O(n)`)

![Code optimization comparison without vs with kernel](docs/assets/code_optimization_compare.png)

### 5. Product Landing Page (`SOLARIS V9 Pro`, 3 runs)

![3-run smartphone stability matrix](docs/assets/stability_smartphone_3runs.png)

### 6. 3D French Château (`chateau_3d.html`, 3 independent runs — `v1.2.4` Pure WebGL, `0/3 → 2/3` PASS)

![3-run 3D chateau v1.2.4 comparison](docs/assets/stability_chateau3d_3runs.png)

Re-tested in **`v1.2.4`** (`max_tokens=32,768`, `2560×1600` 2× Retina captures, `deeprelay/deepseek-v4.1-flash-1214`, blind judge `deeprelay/glm-5.3-flash`, **`$0` VLM** inside Kernel), replacing the obsolete `v1.0.1` run:

| Run | Baseline (`32k`) | Kernel `v1.2.4` (`$0` VLM) | Cost USD (Base → Kernel) | Output Tokens | 0-VRAM Defects |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Run R1** | `FAIL 4/10` (orange fog, no moat) | **`PASS 8/10`** (`t=3`, `gl=0`) | `$0.003853` → **`$0.003661` (`-5.0%`)** | `15,991` → `12,537` (`-21.6%`) | `1` → `1` |
| **Run R2** | `FAIL 4/10` (striped dry slab) | **`PASS 8/10`** (`t=5`, `gl=0`, 2-strikes recovery) | `$0.004234` → `$0.006958` (`+64.3%`) | `17,579` → `25,398` (`+44.5%`) | `1` → `1` |
| **Run R3** | `FAIL 4/10` (fog washout, `4/6` dead) | `4/10` (`t=1`, `gl=0`, clean render) | `$0.003348` → `$0.003549` (`+6.0%`) | `13,890` → `13,940` (`+0.4%`) | `3` → **`0`** |
| **TOTAL / AVG (3 runs)** | `0/3` · `4.00/10` · `5` def | **`2/3` · `6.67/10` (+2.67) · `2` def** | `$0.003812` → `$0.004723` (`+23.9%`) | `15,820` → `17,292` (`+9.3%`) | **`5` → `2` (`-60.0%`)** |

*Honest cost note:* average cost per run was `+23.9%` higher because `R2` hit a duplicate-`let` JS bug that triggered the 2-strikes breaker rebuild (`t=5`, recovering from crash to **`PASS 8/10`**). `R1` was **`-5.0%` cheaper**, `0/3` Kernel runs crashed (`gl=0` on 3/3), and USD/PASS was **`$0.007084`** (vs `N/A` on Baseline with `0/3` passes).

### 7. 2D Pure-Code Sunset (`sunset_2d.html`, 3 runs — `2/3` vs `1/3`, `-28.9%` cost, `$0` VLM)

![3-run 2D sunset visual comparison](docs/assets/sunset2d_3runs.png)

<details>
<summary>Pure-code 2D Sunset: side-by-side procedural JavaScript structure (Run 1)</summary>

![Pure-code 2D sunset JavaScript structure comparison](docs/assets/sunset2d_code_compare.png)

</details>

### 8. 3-Scene 3D WebGL Suite (`v1.2.4` — 2× Retina Visuals, `3/3 PASS` & Per-Scene Costs)

![3-scene 3D WebGL visual and cost comparison v1.2.4](docs/assets/bench_3d_3scenes.png)

Both arms ran identically with **`max_tokens=32,768`** (`0/6` truncated, `0` external CDN / no Three.js, `2560×1600` 2× Retina Playwright captures, `deeprelay/deepseek-v4.1-flash-1214`, blind judge `deeprelay/glm-5.3-flash`, **`$0` VLM** inside Kernel). Kernel loaded only the shipped [`references/webgl-mini.md`](.agents/skills/reliability-kernel/references/webgl-mini.md) via `rk_router.py` `reference_hint` and hit **`3/3 PASS` at `8/10` across every scene** with **`0` crashes, `0` empty frames, and `gl=0` on 3/3**:

| Scene | Baseline (`32k`) | Kernel `v1.2.4` (`$0` VLM) | Cost USD (Base → Kernel) | Output Tokens | 0-VRAM Defects |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **French Renaissance Loire Château** | `FAIL 2/10` (`gl=1280`, empty void) | **`PASS 8/10`** (`t=2`, `gl=0`) | `$0.004702` → **`$0.003926` (`-16.5%`)** | `19,532` → `13,667` (`-30.0%`) | `8` → **`1`** |
| **Coastal Rocky Island Lighthouse** | `FAIL 2/10` (pitch-black void) | **`PASS 8/10`** (`t=1`, `gl=0`) | `$0.003735` → `$0.003836` (`+2.7%`) | `15,498` → `15,134` (`-2.3%`) | `3` → **`0`** |
| **Japanese 3-Tier Pagoda Pavilion** | `FAIL 4/10` (fog washout, UI overlap) | **`PASS 8/10`** (`t=1`, `gl=0`) | `$0.003232` → `$0.003480` (`+7.7%`) | `13,401` → `13,650` (`+1.9%`) | `2` → **`0`** |
| **TOTAL / AVG (3 scenes)** | `0/3` · `2.67/10` · `13` def | **`3/3` · `8.00/10` (+5.33) · `1` def** | **`$0.003890` → `$0.003747` (`-3.7%`)** | **`16,144` → `14,150` (`-12.3%`)** | **`13` → `1` (`-92.3%`)** |

<details>
<summary>Multi-run honesty note (earlier pre-v1.2.4 benchmarks & known visual caveats)</summary>

- On the earlier `v1.2.3` run (`1280×800`), Kernel scored **`2/3` vs `1/3` PASS** (`6.00` vs `3.67/10`, `$0.002549` vs `$0.003935`/scene **`-35.2%`**, `0` vs `14` defects, `gl=0` 3/3).
- Across the 4 earlier pre-`v1.2.3` raw-WebGL stress tests (`12` Baseline vs `12` Kernel pairs on `deeprelay/deepseek-v4.1-flash-1214`), Kernel achieved **`4/12` vs `1/12` strict pass (`4×`)**, **`4.67` vs `3.58/10`**, **`~$0.00296` vs `~$0.00393/scene` (`-24.8%` USD)**, **`0` vs `2` truncated**, and **`14` vs `25` objective defects**.
- Note on `v1.2.4` renders: because the camera pitches downward slightly (`pitch=0.27`), the circular water disc's far `uHorizonCol` peach fade band meets the darker upper CSS sky gradient above the horizon line, and the lighthouse beam cone extends wide across the horizon. Both are subtle aesthetic refinements left open for future work while every landmark, bridge, pier, lantern, and water body renders crisply with `gl=0`.

</details>

## Scope & Honest Trade-offs

- **Application-level guardrails (not an OS sandbox):** `rk_gate.py` blocks dangerous commands, secret reads, and prompt injections as strong defense-in-depth, but complements rather than replaces OS/container isolation.
- **Highest ROI on multi-file codebases:** Measured live savings are **`-71%` to `-85%` input tokens** and **`0` citation/import hallucinations** on multi-file repos. Single-file greenfield creative tasks benefit mainly from structured rubrics and runtime checks rather than token compression.
- **Visual judgement limits:** Deterministic 0-VRAM checks catch crashes, blank canvases, overflow, contrast and dead controls, but cannot tell whether a 3D model is upside down or aesthetically good. For that, inspect the `--capture` PNGs with a multimodal agent. Raw hand-written 3D on small models stays variable.
- **Optional environment flags:** Core stays 100% Python stdlib (`0` required deps, `0 MB VRAM`). Pass `--runtime` (requires optional `playwright`) for headless DOM/layout/WCAG/canvas checks, `--strict-ui` for framing/structure hard gates, `--capture <dir>` to save renders, set `RK_STOP_UI_RUNTIME=1` to run it automatically on Stop, and set `RK_STRICT_SLICE=1` to block unsliced reads of files `> 250` lines.
- **Language depth:** Deepest AST grounding is Python and JS/TS (relative imports, `tsconfig`/`jsconfig` aliases, `package.json` `--strict-deps`, named ES exports, and exported function arities); Go checks local `go.mod` packages; Rust checks `mod` declarations and `use crate::` symbols; HTML cross-grounds DOM IDs, local assets, and `<style>` braces.

---

## Quickstart (1 Command, Windows / macOS / Linux)

```bash
# Install across all 7 AI platforms + closed-world stdio MCP (5 tools)
python install.py --target /path/to/your-project --platforms all --with-mcp

# Optional ROI profile: eco (strict bounded reads + outline) | balanced (default) | strict
python install.py --target /path/to/your-project --platforms all --profile eco --with-mcp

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
| **[`rk_context.py`](.agents/skills/reliability-kernel/scripts/rk_context.py)** | AST/HTML index, `--map`, `--slice`, `--callers`, `--patch`, `--savings` | `--callers <sym> --brief`, `--patch <file> --patch-file -` |
| **[`rk_ground.py`](.agents/skills/reliability-kernel/scripts/rk_ground.py)** | Python AST, deep JS/TS (`@/*`, deps, arities), HTML DOM/CSS & receipts | `--check-code --diff --strict-deps --brief` |
| **[`rk_verify_gate.py`](.agents/skills/reliability-kernel/scripts/rk_verify_gate.py)** | Standalone pre-tool SHA-256 & lockfile integrity verifier | `--platform <host> --event pre_tool --check-only` |
| **[`rk_discover.py`](.agents/skills/reliability-kernel/scripts/rk_discover.py)** | Supply-chain prompt-injection scanner & SHA-256 lockfile audit | `--mode audit\|lock\|bootstrap --scope workspace` |
| **[`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py)** | Fail-closed multi-host firewall, `[RK-COST]` & `[RK-GROUND]` hooks | `--platform <host> --event <phase>` |
| **[`rk_reqs.py`](.agents/skills/reliability-kernel/scripts/rk_reqs.py)** | Verbatim Zero-Skip `REQ-01..N` ledger + locked `.rk/contract.json` & `.rk/SPEC.md` | `--set-contract`, `--verify-contract`, `--add`, `--resolve` |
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
