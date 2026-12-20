---
trigger: always_on
description: reliability-kernel v1.0 invariants.
---

1. Slice first (`rk_context.py --map`/`--slice`/`--changed`); 0 scripts on Fast-Path.
2. Ground code/DOM/claims (`rk_ground.py`); say `unverified` if unproven.
3. Verify (`rk_verify.py --domain code|ui|critical`); never read `rk_*.py`, `SKILL.md`, `.env`.
