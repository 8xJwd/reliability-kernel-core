---
name: reliability-kernel
description: Anti-hallucination grounding, AST context slicing, and fail-closed security firewall (v1.0).
license: MIT
compatibility: Python 3.10+ stdlib-only across Antigravity, Claude Code, Cursor, Gemini CLI, Codex, Copilot, OpenHands
metadata:
  version: "1.0.0"
  deps: "0"
allowed-tools: Bash Read Edit Write Grep Glob
---

# reliability-kernel v1.0

Scripts in `.agents/skills/reliability-kernel/scripts/` (0 external deps, 0 MB VRAM).
Routing: **Fast-Path** (0 scripts) -> **Slow-Path** (`code` / `ui`) -> **Critical** (block secrets/destructive diffs, enforce `--dry-run`).

1. **Cut Token Cost (`rk_context.py`)**:
   - Map & slice before editing: `python rk_context.py --map --query "<task>" --budget 900 --brief`, `--slice file.py:sym --brief`, `--changed --brief`.
2. **Zero Hallucinations (`rk_ground.py`)**:
   - Verify Python AST, JS/TS imports & HTML DOM/CSS: `python rk_ground.py --check-code --diff --brief`.
   - Ground claims, line ranges & receipts: `python rk_ground.py --check-claim "<text>" --require-receipt --brief`. Say `unverified` if unproven.
3. **Oracles, Ledger & Recovery (`rk_verify.py`, `rk_reqs.py`, `rk_state.py`)**:
   - Log constraints (`rk_reqs.py --add|--resolve`), verify (`rk_verify.py --domain code|ui|critical --brief`), and trigger **2-Strikes** clean rollback (`rk_state.py --rollback-and-brief <ID>`).
   - Strict audit: `python rk_judge.py --strict-10 --brief`.
