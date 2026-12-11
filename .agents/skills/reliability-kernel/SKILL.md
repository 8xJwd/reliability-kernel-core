---
name: reliability-kernel
description: Adaptive 3-tier orchestrator with Zero-Skip requirement tracking, cognitive posture adaptation, universal foveal vision, quarantine & oracle QA.
license: MIT (see LICENSE)
compatibility: Python 3.10+ (stdlib core), optional Playwright/Pillow/FFmpeg/Win32 UIA; degrades gracefully from S4 down to S0.
metadata:
  tier: "1"
  priority: "universal"
  version: "0.1.0"
  owner: "8xJwd"
allowed-tools: Bash(python:) Bash(python3:) Bash(git:) Read
---

# reliability-kernel v0.1 — Adaptive Cognition, Zero-Skip & Verification Engine

## 1. Decision Tree: Fast-Path vs Slow-Path vs Critical

- **Fast-Path (`TIER_0_DIRECT`)**: Simple Q&A, short creative prose, explanations, zero side effects -> Answer directly in natural prose with zero scripts, zero state files, and zero hook blocking.
- **Slow-Path (`TIER_1_LEAN` / `TIER_2_RIGOROUS`)**: Concrete engineering, UI, game, video, data, writing, or ambiguous multi-step builds -> Enforce Zero-Skip, parsimony, and deterministic oracle verification before stopping (`TIER_2_RIGOROUS` requires `rk_state.py` + clean-context `independent-evaluator`).
- **Critical (`SLOW_PATH_FAIL_CLOSED`)**: Deployments, schema drops, credentials, deletes, or bulk external writes -> Always `--dry-run`, enforce `rk_verify.py --domain critical --brief`, and require explicit human approval.
- **Cognitive Modes**: `ANALYTICAL_RIGOROUS` (contracts/edge cases), `CREATIVE_EXPLORATORY` (visual/narrative craft), or `HYBRID_PHASED` (Phase 1 Logical -> Phase 2 Creative -> Phase 3 Cross-Verification).

## 2. Zero-Skip Protocol & Parsimony

- **Zero-Skip (`rk_reqs.py`)**: On every non-trivial prompt, decompose every explicit requirement and negative constraint via `rk_reqs.py --add <feature|constraint|negative_constraint|ui|format> "<text>"`, and close each item via `--resolve REQ-XX verified "<evidence>"` (no empty evidence) before stopping.
- **Parsimony Rule**: Prioritize `CLI > max 2-3 TRUSTED skills > max 3-5 MCP lazy`. Execute mono-agent by default; delegate only for parallel read exploration or final `independent-evaluator` audit.
- **Black-Box CLIs & One-Shot Preflight**: Never read `rk_*.py` or this `SKILL.md` during tasks. On hybrid, UI, media, or complex tasks run `rk_router.py --preflight --query "<summary>"` **once** (use `toolbox` for trusted tools and `repo_map` to skip blind directory scans).

## 3. Seven-Domain Execution & Oracle Matrix (`rk_verify.py --brief`)

| Domain | Required Craft & Deterministic Oracle |
| :--- | :--- |
| **Code** | `pytest` (240s timeout), `mypy --strict`, `ruff`, `tsc`/`cargo`/`go`, hollow-test/tamper checks, optional `--mutate` AST check. |
| **UI / Web** | HTML5 + external JS (`node --check`) + root asset resolution + live Playwright DOM/layout/explorer (`--live`). |
| **Video Game** | Decouple `input -> verb -> seam`; verify `godot --headless --path . <scene> -- --fixed-fps=60` or `SDL_VIDEODRIVER=dummy` Pygame tests + `--hitbox-json` physics/hitbox invariants. |
| **Video Editing** | Validate `.otio`/`.fcpxml`/`.edl` via OpenTimelineIO (`MissingReference == 0`); for MP4/MOV run FFmpeg `blackdetect`, `freezedetect`, `silencedetect`, `ebur128` + timestamped 4x3 contact sheet (`%{pts:hms}`) + human signoff. |
| **Research / Data** | Verify `.py`/SQL assertions, CSV/TSV (UTF-8, formula injection, sentinels, duplicates), strict JSON/JSONL, read-only SQLite integrity, and source freshness. |
| **Writing / Strategy** | Rubric + Markdown oracle (closed fences, zero stubs/empty sections, valid links/tables) + `independent-evaluator` + human signoff. |
| **Simple / Critical** | Simple -> Fast-Path direct; Critical -> `--dry-run`, secret/mass-delete scan, and explicit human approval. |

## 4. Universal Foveal Vision (`rk_vision.py` & `rk_mcp.py`)

Run `rk_vision.py --mode <web|image|video|watch|live|desktop> --detail <companion|foveal|text> --brief` per `vision_plan.surface` (`agent_browser` | `host_desktop` with `--approve-desktop` | `media_file`). Use `--explore`, `--find`, `--act`, `--responsive`, and `delta_vs_prev` (or stdio MCP `rk_mcp.py`).

## 5. Circuit Breaker & Anti-Rationalization Guards

- **Anti-Rationalization Guards**: Never skip failing tests, never replace execution with code inspection, never simulate a missing tool, never keep patching after **2 consecutive failures**, and never flip a verified conclusion on "are you sure?" without re-running verification.
- **2-Strikes Circuit Breaker**: Failure 1 -> single targeted fix + re-verify. Failure 2 -> `rk_state.py --record-failure <id>`, `--rollback-and-brief <id>`, reset in a fresh context window.
- **Graceful Degradation (Non-S4)**: Without shell/hooks (S0/S1), load `references/compact-profile.md` manually.
