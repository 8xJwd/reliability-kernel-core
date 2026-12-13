# Security Policy

## Supported Versions

Only the active `v1.x` release line on `main` receives security updates and capability lockfile hardening.

| Version | Supported |
| :--- | :---: |
| `v1.x` | Yes |

## Security Threat Model & Built-in Defenses

`reliability-kernel-core` enforces fail-closed runtime guardrails across 7 AI coding agent hosts:

- **Supply-chain prompt injection (`rk_discover.py`)**: Recursively scans skills, scripts, subagents, and cached MCP tool schemas for invisible Unicode (`U+200B..U+200F`, `U+2060..U+206F`, `U+FEFF`, tag characters), RTL bidi overrides, Cyrillic/Greek identifier homoglyphs, NFKC-split obfuscation, `<IMPORTANT>`/`<SYSTEM>` directives, cross-server tool shadowing, and SHA-256 lockfile drift (`QUARANTINED`, `DRIFT_QUARANTINED`, `UNAPPROVED_QUARANTINED`).
- **Closed-World MCP & Multi-Stage PreTool Firewall (`rk_gate.py`)**:
  - Intercepts every tool category across hosts (`Bash`, `PowerShell`, `Read`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`, `Grep`, `Glob`, `WebFetch`, and `mcp__*`) with fail-closed JSON argument parsing.
  - Runs multi-stage shell de-obfuscation (quotes/concatenation collapse, backslash unescaping, ANSI-C `$'...'` & hex/octal/unicode/character escapes, multi-pass variable assignment expansion, Base64 decoding, `rev` checks) and brace/`fnmatchcase` glob matching before rule evaluation to block secret reads (`.env*`, SSH keys, cloud/package credentials) while allowing safe template files (`.env.example`, `.env.sample`, `.env.template`).
  - Blocks environment/credential dumps (`env`, `printenv`, `export -p`, `declare -p`, `set`, `compgen -v`, `/proc/*/environ`, PowerShell `Env:`, `os.environ`, `process.env`) and expansions of secret-named variables (`$GITHUB_TOKEN`, `$OPENAI_API_KEY`, `$env:...`, `${!...}`).
  - Uses `shlex` command tokenization to block recursive/force deletion of critical roots/home paths (including quoted `"$HOME"`, `"$USERPROFILE"`, `~`, `/`, `.`) and force pushes/deletes (`-f`, `-uf`, `--force`, `+refspec`, bare `--force-with-lease` on `main`).
  - Blocks SSRF targets (`localhost`, RFC1918, `169.254.169.254`, obfuscated hex/int/octal IPs, `file://`) and URL credential leaks in `WebFetch`, secret globs in `Grep`/`Glob`, and symlink/traversal escapes in file tools.
- **Anti-Tamper Self-Protection**: Protects all 7 host hook configs (`.claude/settings.json`, `.agents/hooks.json`, `.cursor/hooks.json`, etc.), rules, `rk_*.py` scripts, `.rk/` state/lockfiles, `rk_discover.py --mode lock`, and `install.py --uninstall` from agent tampering unless `RK_ALLOW_KERNEL_SELF_EDIT=1` is explicitly set in the host environment.
- **Zero-Skip & Anti-Tamper (`rk_reqs.py`, `rk_verify.py`, `rk_state.py`)**: Tracks explicit prompt requirements and negative constraints before allowing completion, detects hollow/assertionless tests and test-stripping diffs, and enforces Git checkpoint rollback on repeated failures.
- **Automatic 6-pillar self-judgment (`rk_judge.py`)**: Audits workspace security hygiene (exposed `.env`, lockfile drift/CRLF, quarantined items), static code/JS quality, hollow/failing tests, requirements completeness, contract/link integrity, and CI/media craft automatically (`--strict-10`).

## Scope & Honest Limitations

Static PreTool hook inspection is a strong deterministic defense-in-depth guardrail, **not** an OS-level kernel sandbox. If an agent is allowed to execute arbitrary compiled binaries, external scripts already on disk, or unsandboxed network/container workloads outside shell inspection, static filtering alone cannot substitute for OS/container isolation, least-privilege tokens, and secret managers (do not store production credentials plaintext inside an agent-accessible workspace).

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories at:

- `https://github.com/8xJwd/reliability-kernel-core/security/advisories/new`

Do **not** open public GitHub issues for unpatched vulnerabilities, credential exposure reports, or bypass payloads. Include reproduction steps, affected script/platform, and expected vs. observed behavior.
