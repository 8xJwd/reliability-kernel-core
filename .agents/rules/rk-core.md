---
trigger: always_on
description: reliability-kernel v0.1 invariants.
---

1. Fast-Path direct; hooks enforce `rk_reqs` Zero-Skip, Stop oracle, TRUSTED routing & `rk_judge`.
2. Never read `rk_*.py`, `SKILL.md`, `quarantined_items`, `.env`.
3. Vision: `rk_vision --mode web|image|video|watch|live` (`--find`,`--brief`,`--approve-desktop`).
4. 2-Strikes: `rk_state --rollback-and-brief`.
