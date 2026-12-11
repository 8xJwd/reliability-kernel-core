# AGENTS.md — reliability-kernel v1.0

Fast-Path direct (0 hooks). Slow-Path: safety/Stop gates. Scripts: `.agents/skills/reliability-kernel/scripts/`.

1. **Zero-Skip**: batch edits; skip `rk_router` on plain code. `rk_reqs.py --add constraint "<r>" / --resolve REQ-01 verified "<ev>"`, `rk_verify.py --domain code --brief`, `rk_judge.py --strict-10 --brief`, `rk_state.py`, `independent-evaluator`.
2. **Black-Box**: NEVER read `rk_*.py`/`SKILL.md`; use `--brief`/`fix_hints` (`--mutate` tests).
3. **Code**: strict typing (`list[int]`, `X | None`), sorted imports, <=88 cols, `ValueError`.
4. **Vision**: UI/media -> `rk_router.py --preflight --query "<t>"` ONCE (`toolbox`), `rk_vision.py --mode web|image|video|watch|live|desktop --detail companion|foveal|text --brief` (`--explore`,`--find`,`--act`,`--approve-desktop`).
5. **Safety**: Closed-World Tools; block `.env`/keys/`quarantined_items`; dry-run+signoff; 2-Strikes rollback.
6. **Pointers**: `SKILL.md`, `references/compact-profile.md`, `.agents/agents/independent-evaluator.md`, `.rk/capabilities.manifest.json`.
