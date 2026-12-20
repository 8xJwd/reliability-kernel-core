# AGENTS.md — reliability-kernel v1.0

Fast-Path: 0 scripts. Code/UI/Critical: `.agents/skills/reliability-kernel/scripts/`.

1. **Cost-First**: `rk_context.py --map --budget 900 --brief`, `--slice file:sym`, or `--changed`; never dump whole files.
2. **Ground**: `rk_ground.py --check-code --diff --brief` & `--check-claim`; zero invented files, DOM IDs, kwargs, or flags.
3. **Oracles**: `rk_verify.py --domain code|ui|critical --brief`; 2-Strikes rollback (`rk_state.py`).
4. **Security**: Never read `rk_*.py`, `SKILL.md`, `.env`, or `quarantined_items`.
