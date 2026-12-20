# Compact Operational Profile (v2.0)

- **Fast-Path**: Direct Q&A -> 0 scripts, 0 tool calls.
- **Anti-Hallucination Loop**:
  1. `rk_context.py --map --query "<task>" --budget 900 --brief` -> `--slice file:sym`
  2. Edit target symbols/lines minimally.
  3. `rk_ground.py --check-code --diff --brief` (catches fake imports, kwargs, broken DOM IDs, stale claims)
  4. `rk_verify.py --domain code|ui|critical --brief`
- **2-Strikes Breaker**: 2 consecutive failures -> `rk_state.py --rollback-and-brief <ID>` before retrying.
- **Fail-Closed Firewall**: `rk_verify_gate.py` -> `rk_gate.py` block secrets, tampering, SSRF, and destructive shell commands.
