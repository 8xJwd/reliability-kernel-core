# Changelog

All notable changes to **`reliability-kernel-core`** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.4] - 2026-12-23

### Added
- **Photographic Pure-WebGL Starter Upgrade (`references/webgl-mini.md`, `0 B` always-on tax)**:
  - Added HiDPI `window.devicePixelRatio` resize helper (capped at `2×`), cohesive golden-hour / day / night CSS sky presets matched to `uHorizonCol`, and a copy-ready single-program GLSL fragment shader featuring directional sun key (`max(dot(N, L), 0.0) * 0.88`), warm grazing rim light (`0.14`), waterline contact AO (`0.86..1.0`), Fresnel reflective ocean/moat/pond shading with animated sun-glitter path, and radial water horizon fade (`uWaterFade = 210.0`).
  - Standardized circular `waterMesh` (`radius = 240`, 48 segments) at `y = 0.0`, heroic 3/4 framing (`fov = 40°`, `yaw = 0.56`, `pitch = 0.27`, `far = Math.max(600, camDist * 4.5)`), and camera-facing foreground composition (`+z` / `+x`) so bridges, piers, parterre gardens, and lanterns sit unobstructed over open reflective water.
- **3-Scene 3D WebGL 2× Retina Benchmark (`docs/assets/bench_3d_3scenes.png`)**:
  - Live `max_tokens=32,768` A/B run (`deeprelay/deepseek-v4.1-flash-1214`, `2560×1600` 2× Retina captures, blind judge `deeprelay/glm-5.3-flash`, `$0` VLM inside Kernel): **`3/3` vs `0/3` PASS**, **`8.00` vs `2.67/10` (`+5.33`)**, **`$0.003747` vs `$0.003890`/scene (`-3.7%`)**, **`14,150` vs `16,144` out tokens (`-12.3%`)**, **`73.90s` vs `85.14s` (`-13.2%`)**, **`1` vs `13` objective defects (`-92.3%`)**, and **`0` crashes / `0` empty frames (`gl=0` 3/3)**.

## [1.2.3] - 2026-12-23

### Added
- **Anti-Crash Error Slicing & Patch Safety Guards (`rk_context.py`, `tests/test_grounding_and_context.py`)**:
  - `slice_error_context()` expands backward lookback around syntax/runtime errors (`-26..+10` lines, staying strictly `<= 40` lines for single-site errors) and automatically pulls enclosing declarations for `is not defined` / `ReferenceError` identifiers (`±4` lines).
  - `apply_search_replace_blocks()` strips accidental `L123:` line-number prefixes copied from `slice_error_context()`, rejects no-op blocks (`src == dst`), and rejects corrupted replacement blocks containing stray conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`).
  - Added `test_slice_and_patch_antigravity_crash_guards()` in `tests/test_grounding_and_context.py`.
- **3-Reversal Z-Fight Calibration (`rk_verify.py`)**:
  - Upgraded `zfight_stripe_pct` to require **3 consecutive alternating luminance reversals** (`> 28.0` across `x-2, x, x+2, x+4`), eliminating false-positive z-fighting triggers on normal architectural windows and ocean ripples (`0.00%–0.59%` on clean renders).
- **WebGL Exposure, Ripple & Scope-Safety Guidance (`references/webgl-mini.md`)**:
  - Added concise guidance for horizontal rotating light beams (`dy` in `-0.05..0.05`), subtle water ripples (`0.025`), capped wall/roof albedo (`<= 0.86`, `sunCol <= 1.05`), and declaring helper closures at function scope rather than inside `for` loops.
- **3-Scene 3D WebGL A/B Benchmark (`docs/assets/bench_3d_3scenes.png`)**:
  - Post-correction `max_tokens=32,768` A/B run (`deeprelay/deepseek-v4.1-flash-1214`, blind judge `deeprelay/glm-5.3-flash`, `$0` VLM): **`2/3` vs `1/3` PASS**, **`6.00` vs `3.67/10` (`+2.33`)**, **`$0.002549` vs `$0.003935`/scene (`-35.2%`)**, **`$0.003824` vs `$0.011804`/PASS (`-67.6%`)**, **`10,051` vs `16,330` out tokens (`-38.5%`)**, **`0` vs `14` objective defects**, **`0` empty / `0` crashes (`gl=0`, `t=1` on all 3 Kernel scenes)**.

## [1.2.2] - 2026-12-23

### Added
- **Verified Pure-WebGL Starter Reference (`references/webgl-mini.md`, `0 B` always-on tax)**:
  - Added compact 30-line column-major matrix math (`mat4Mul`, `perspective` with `f = Math.max(400, camDist * 3.5)`, `lookAt`) and 3 separate non-interleaved VBO uploads (`vboP`, `vboN`, `vboC`, `stride=0`), keeping wide seabed/horizon slabs out of `sceneMesh` and vivid blue-teal `[0.10, 0.36, 0.58]` water in `waterMesh`.
  - `rk_router.py` exposes `reference_hint: ".agents/skills/reliability-kernel/references/webgl-mini.md"` when `domain == "ui"` and 3D/WebGL tokens match (leaving `QUALITY_RUBRICS["ui"]` identical across UI queries).
- **Static WebGL Anti-Hallucination Checks & Empty-Plane Hard-Fail (`rk_verify.py`, `rk_context.py`)**:
  - `rk_verify.py` `_check_inline_js()` catches transposed row-major `mul()` (`a[i*4]*b[j] + a[i*4+1]*b[4+j]`) and scalar-interleaved VBO uploads (`buf[i*3] = p[i]`) statically before runtime.
  - `rk_verify.py` `_analyze_canvas_pixels()` promotes missing-subject empty planes (`flat_mid_slab_pct >= 25.0` and `mid_edge_pct < 3.0`) to hard `issues` even when `strict_ui=False`.
  - `rk_context.py` `slice_error_context()` prioritizes WebGL runtime API lines (`gl.uniform*`, `getUniformLocation`, `getAttribLocation`, `enableVertexAttribArray`, `vertexAttribPointer`, `drawElements`, `blendFunc`).
  - Added unit tests in `tests/test_verify.py`, `tests/test_grounding_and_context.py`, and `tests/test_router_reqs.py`.

### Changed
- **README Benchmark Cleanup (Option 1)**:
  - Removed the noisy single-run `v1.2.1` raw-WebGL poster (`docs/assets/bench_3d_3scenes.png`) from the headline scorecard and documented the honest 4-run (12-pair) raw-WebGL stress-test aggregate (`4/12` vs `1/12` PASS, `-24.8%` USD, `0` vs `2` truncated, `14` vs `25` objective defects) inside a collapsed `<details>` block.

## [1.2.1] - 2026-12-23

### Added
- **0-VRAM 3D WebGL Visual Detectors & Compositor Fallback (`rk_verify.py`, `tests/test_verify.py`)**:
  - Added `mid_blown_white_pct` (`>= 6.0%` when `top_luma < 210.0`) detecting overexposed/clipped `#FFFFFF` highlights in shaded subjects.
  - Added `top_border_crop_pct` (`>= 2.0%`) detecting subjects slicing through the top viewport border against uniform/gradient skies.
  - Added `zfight_stripe_pct` (`>= 1.2%`, per-step luminance reversal threshold `> 28.0`) detecting high-frequency coplanar z-fighting/striping without altering `scene_map`'s 5 keys.
  - Added a WebGL compositor screenshot fallback in the runtime oracle when `toDataURL()` yields a blank buffer (`unique_buckets < 6`) on canvases without `preserveDrawingBuffer: true`.
  - Added 3 deterministic unit tests in `tests/test_verify.py`: `test_canvas_analyzer_detects_overexposed_white_clipping`, `test_canvas_analyzer_detects_top_border_crop`, and `test_canvas_analyzer_detects_zfight_striping`.
- **3D Lighting, Framing & Z-Fighting Slicing Guidance (`rk_context.py`, `rk_router.py`)**:
  - `rk_context.py` `slice_error_context()` adds cues for `overexposed`, `clipped`, `albedo`, `diffuse`, `crop`, `margin`, `z-fighting`, `striping`, `coplanar`, and `camera` mapping directly to shader/camera/water lines.
  - `rk_router.py` `UI_RUBRIC[0]` emphasizes multiplicative shading (`albedo * (ambient + diffuse)`), per-vertex colors (`aCol`), bounding-box auto-framing (`>= 14%` margin), and depth-buffered WebGL for 3D alongside bezier curves for 2D.
- **3-Scene 3D WebGL Visual & Cost Benchmark (`docs/assets/bench_3d_3scenes.png`)**:
  - Added full honest A/B comparison across `chateau`, `lighthouse`, and `pagoda` at **`max_tokens=32,768`** (`0/6` truncated, `deeprelay/deepseek-v4.1-flash-1214`, blind judge `deeprelay/glm-5.3-flash`, `$0` VLM inside Kernel): **`1/3` vs `0/3` pass**, **`-19.9%` avg cost/scene** (`$0.003072` vs `$0.003834`), **`-29.5%` avg output tokens** (`11,223` vs `15,911`), **`8` vs `9` objective defects**. Also documents the `16k` truncation run (`2/3` vs `0/3` pass, `-16.1%` cost, `2/3` Baseline truncated).

## [1.2.0] - 2026-12-22

### Added
- **Output-Token & Total-Cost Reduction (`--callers`, `--patch`, `[RK-COST]` Rewrite Nudge)**:
  - `rk_context.py` adds `find_callers()` + CLI `--callers <symbol>` (`--max-hits 25`, `--brief`) locating 1-hop definitions and call/import sites across Python & TS/JS (including `Class.method`), plus `parse_search_replace_blocks()` and `apply_patch_file()` + CLI `--patch <file> --patch-file <path|->` applying 3-tier `SEARCH/REPLACE` blocks and recording output-token savings.
  - `rk_mcp.py` exposes `action="callers"` on the `rk_context` MCP tool.
  - `rk_gate.py` emits a `[RK-COST]` nudge on full-file rewrites (`write_file`/`write_to_file`/`Write` `> 250` lines with `Overwrite=True` or repeat edits), staying silent on initial file creation and small files.
  - Verified live A/B (`deeprelay/deepseek-v4.1-flash-1214`, multi-file Python refactor): **`-82.5%` total cost** (`$0.000263` vs `$0.001507`), **`-83.4%` output tokens**, **`-79.0%` input tokens**, **`-92.8%` lines read**, **`3.8×` faster** (`4.89s` vs `18.82s`), `3/3` `exact` patches in `1` turn.
- **Deep TypeScript / JavaScript Anti-Hallucination Grounding (`rk_ground.py`)**:
  - Resolves `tsconfig.json` / `jsconfig.json` path aliases (`@/*`) with JSONC comment/trailing-comma stripping (`_strip_jsonc`, `_load_ts_path_aliases`).
  - Validates `package.json` dependencies under `--strict-deps`, skipping `44` Node.js core builtins (`_NODE_BUILTIN_MODS`), `node:` specs, subpaths, and static asset extensions while catching undeclared bare and `@scope/pkg` imports (`HALLUCINATED_PACKAGE`).
  - Extracts and checks exported JS/TS function arities (`_extract_js_ts_fn_arities`, `_split_top_level_csv`, `HALLUCINATED_ARITY`), handling TypeScript generics, optional `?`, default `=`, `...rest`, `...spread`, `import type`, and overloaded functions without false positives.
  - Verified live A/B (TypeScript multi-file): **`-48.4%` total cost** (`$0.000114` vs `$0.000221`), `-79.5%` lines read, `15` grounding checks passed (`0` hallucinations).
- **0-VRAM Midground Slab Detector (`rk_verify.py`, `rk_context.py`, `rk_router.py`)**:
  - `rk_verify.py` adds `flat_mid_slab_pct` on canvas `metrics` (keeping `scene_map` unchanged) flagging flat unrendered horizontal bands occluding midground water/light (`>= 16.0%` warning / `strict_ui` error) at `$0` VLM cost.
  - Empirically validated across 9 real Sunset PNGs: flags only `sunset2d_v4_kernel_r3.png` (`21.0%`) with **`0/8` false positives**, and caught a live `NaN` + `43.0%` slab defect in `v5` Run 3 (`43.0% -> 22.0%` after 1 repair turn).
  - `rk_context.py` adds `"slab"`, `"midground"`, `"band"`, `"layer"` slicing cues; `rk_router.py` tightens `UI_RUBRIC[0]` to emphasize back-to-front layer order.

## [1.1.0] - 2026-12-21

### Added
- **User ROI Profiles (`--profile eco | balanced | strict`)**:
  - `install.py` adds `--profile` (default `balanced`), writes tamper-locked `.rk/profile.json`, displays the active profile in `--doctor` / `--status`, and removes it cleanly on `--uninstall`.
  - `rk_gate.py` adds `.rk/profile.json` to `INTEGRITY_LOCK_PATTERNS`, automatically enforcing strict bounded reads with inline symbol outlines (`top 8 symbols + line ranges`) under `--profile eco`.
- **One-Line Multi-Model Savings Report (`rk_context.py --savings --brief`)**:
  - Added `summarize_savings()` and CLI `--savings` flag summarizing cumulative saved tokens and estimated USD savings across DeepSeek (`$0.06/M`), GPT-4o (`$2.50/M`), Sonnet (`$3.00/M`), and Opus (`$15.00/M`).
- **0-VRAM 2D Grounding & Dark-Band Detectors (`rk_verify.py`)**:
  - Added `bot_luma < 12.0` (when `top_luma > 80.0`) dark-bottom-band detection and `lower_vert_cut_pct` abrupt 90° vertical-wall detector (`>= 62.0%` warning / `strict_ui` error) on canvas renders at `$0` VLM cost.
- **Improved 2D Sunset Profitability & Visual Grounding (`v4` Benchmark)**:
  - Refined `rk_router.py` `UI_RUBRIC` line 1 (concise reusable helpers, grounded terrain anchors across `0..W` or tapered to `H`, smooth bezier clouds, 3-plane depth, `devicePixelRatio`, Y-up 3D) while keeping `compact_ui < 1250 B` and always-on rules at `894 B`.
  - Replaced `docs/assets/sunset2d_3runs.png` with the `v4` 3×2 board (`$0` VLM inside Kernel): **`2/3` strict PASS (`7 · 7 · 5`/10)** vs `1/3` (`4 · 8 · 3`/10), **`0/3` floating** (vs `2/3`), **`0/3` 90° cliff walls (`vcut=15.0%` on 3/3)**, **`$0.001343/run` (`-28.9%`)**, and **`$0.002014/PASS` (`-64.4%`)**.
- **FR/EN ROI & Opinion `FAST_PATH` Cues (`rk_router.py`)**:
  - Expanded `_FAST_INTENT_CUES` with cost/ROI/opinion cues (`avis`, `bilan`, `cost`, `cout`, `coût`, `equilibre`, `équilibre`, `feedback`, `opinion`, `rentable`, `rentabilite`, `rentabilité`, `roi`, `verdict`) while keeping `audit` on the rigorous path.

### Changed
- **`rk_context.py` `slice_error_context()`**: Added color-helper inclusion (`mix*`, `lerp*`, `rgb*`, `hsl*`, `color*`, `palette*`) for `NaN`/`addColorStop` failures and 2D grounding patterns (`cliff|terrain|island|lighthouse|pine|cloud|reflect|shimmer`).
- **`rk_gate.py` dead-code cleanup**: Removed 7 redundant local imports (`5 × hashlib`, `2 × subprocess`) and deduplicated unbounded-read inspection into module-level `_load_profile()`, `_file_outline_hint()`, and `_inspect_unbounded_read()`.

## [1.0.1] - 2026-12-21

### Added
- **Locked Verifiable Contract (`.rk/contract.json` + auto-generated `.rk/SPEC.md`)**:
  - `rk_reqs.py` adds `set_contract()`, `render_spec_md()` (strictly `<= 35` lines read-only human summary), and `verify_contract()` enforcing `allowed_paths`, `forbidden_paths`, `forbidden_patterns`, and AST/regex `required_symbols` against real `git status` changes.
  - `rk_reqs.py` CLI adds `--set-contract`, `--allowed-paths`, `--forbidden-paths`, `--forbidden-patterns`, `--required-symbols`, `--verify-contract`, `--changed-files`, `--render-spec`, and `--brief`.
  - `rk_gate.py` adds `contract.json` and `SPEC.md` to `INTEGRITY_LOCK_PATTERNS`, blocking direct Write/Edit/Shell tampering.
- **2-Pass Surgical Error Slicing (`rk_context.slice_error_context`)**:
  - Extracts only `L±15` around reported JS syntax/runtime line numbers (plus `const` declarations & reassignments for `Assignment to constant variable`), and runs a priority pass for 3D backface-culling / depth-sort lines (`backface`, `cull`, `area`, `.sort()`, `z-sort`, `project()`), cutting repair input from `~9,000` tokens down to `~400–730` tokens.
- **Full A/B Visual Benchmarks (`docs/assets/`)**:
  - Added side-by-side comparison boards covering multi-file code (`settlement/processor.py`), `O(n²) → O(n)` optimization (`inventory/reconcile.py`), 3D Château v2 (`3/3` PASS, `-17.3%` cost vs Baseline, `-40.1%` vs `v1.0.0`), and pure-code 2D Sunset (`sunset2d_3runs.png` + `sunset2d_code_compare.png`).

### Fixed
- **`rk_verify.py` runtime JS error line extraction**: `pageerror` handler now extracts line/column numbers from `err.stack` (`(Lline:col)`) so repairs target the exact failing line immediately.
- **`rk_verify.py` WCAG `background-clip: text` false positive**: skips an element's own text-clipped gradient in `effectiveBg()` and evaluates the gradient foreground against the parent backdrop instead of falsely flagging `1:1` contrast.
- **`rk_router.py` procedural concision**: refined `UI_RUBRIC` (still 3 neutral lines) to encourage concise reusable procedural helpers and avoid 16k-token truncation and bloated 3D output.

## [1.0.0] - 2026-12-20

### Initial Clean `v1.0.0` Release (Anti-Hallucination + Token Cost + Fail-Closed Firewall)
- **Deterministic Multi-Language Anti-Hallucination Engine ([`rk_ground.py`](.agents/skills/reliability-kernel/scripts/rk_ground.py))**:
  - Python AST verification (syntax, local/relative imports, exported attributes, function signatures/keyword args with `difflib` hints, optional `--strict-deps`).
  - JS/TS relative import **and** named ES export cross-grounding (skipping wildcard re-exports).
  - Go local `go.mod` package import checks and Rust non-inline `mod` + `use crate::module::Symbol` checks.
  - HTML↔JS DOM cross-grounding (`HALLUCINATED_DOM_ID`, missing local assets, `<style>` CSS brace balance), CLI flag grounding (`--check-cli`), and fresh-receipt claim verification (`--check-claim --require-receipt`).
- **Surgical AST Context Slicer & Cost-First Hooks ([`rk_context.py`](.agents/skills/reliability-kernel/scripts/rk_context.py), [`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py))**:
  - Cached incremental AST/HTML symbol index (`.rk/symbol_index.json`), budgeted `--map` outlines, `--slice file:sym`, git-diff `--changed`, cumulative `.rk/cost_telemetry.json` tracking, `[RK-COST]` unbounded-read nudges (`> 250` lines), and opt-in `RK_STRICT_SLICE=1` hard guard.
- **3-Domain Deterministic Oracles + Optional Runtime UI Verification ([`rk_verify.py`](.agents/skills/reliability-kernel/scripts/rk_verify.py), [`rk_router.py`](.agents/skills/reliability-kernel/scripts/rk_router.py))**:
  - **`code`**: `pytest`, `mypy`, `ruff`, anti-stub / git test-tampering checks, `rk_ground`, and diff-scoped AST micro-mutation (`--mutate`).
  - **`ui`**: static HTML/CSS/JS/DOM validation (including duplicate-ID checks) + optional headless Playwright **`--runtime`** oracle (`0 MB VRAM`, skipped gracefully when Playwright is absent): overflow/clipping, peer overlap, WCAG 2.1 contrast with CSS gradient support, alpha-composited `<canvas>` health/framing (`luma_std < 10` error, `10..20` warning), and click-to-DOM/canvas/scroll interactivity probing. Opt-in automatic Stop verification via `RK_STOP_UI_RUNTIME=1`.
  - **`critical`**: secret scanning, mass-deletion diff guard, and SHA-256 lockfile audit.
  - **Lean-by-default UI oracle + opt-in `--strict-ui`**: only objective failures block by default (JS/WebGL errors, blank/empty canvas `mid_edge_pct < 1%`, overflow, dead controls, WCAG `< 3:1`); framing and section/CTA structure become hard gates only with `--strict-ui`. The router's UI rubric is 3 neutral lines (no imposed engine, camera math, or section count).
  - **Hybrid visual perception**: 0-VRAM `scene_map` (band luminance, dark/bright subject ratios) with an unlit-subject check, plus `--capture <dir>` viewport PNG export for multimodal inspection.
  - **Resilient 3-tier patch applier** (`rk_context.apply_search_replace_blocks`): `exact` → `whitespace_normalized` → unique `fuzzy_anchor` (`>= 0.88`).
  - **Patch-only UI rubric & low-friction `FAST_PATH`**: Analytical/review questions in English and French classify as `FAST_PATH` so the Zero-Skip ledger does not nag on simple questions.
- **Fail-Closed Firewall, Supply-Chain Quarantine & 7-Platform Installer ([`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py), [`rk_verify_gate.py`](.agents/skills/reliability-kernel/scripts/rk_verify_gate.py), [`rk_discover.py`](.agents/skills/reliability-kernel/scripts/rk_discover.py), [`rk_judge.py`](.agents/skills/reliability-kernel/scripts/rk_judge.py), [`install.py`](install.py))**:
  - Standalone pre-tool SHA-256 hash verifier (`rk_verify_gate.py`), capability-marker inline-exec policy, fail-closed `~user`/path resolution, invisible-Unicode & prompt-injection quarantine, default `--lock-readonly` protection, 5-pillar strict judge (`rk_judge.py --strict-10`), closed-world stdio MCP server (`rk_mcp.py`, 5 tools), and 1-command lifecycle installer across Antigravity, Claude Code, Cursor, Gemini CLI, Codex, OpenHands, and GitHub Copilot.
