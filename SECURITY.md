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
  - Runs multi-stage shell de-obfuscation (NFKC/invisible-Unicode stripping, quotes/concatenation collapse, backslash unescaping, ANSI-C `$'...'` & hex/octal/unicode/character escapes, multi-pass variable assignment & `${VAR:-default}` expansion, Base64 decoding, `rev` checks, recursive `bash -c`/`sh -c`/heredoc/herestring unwrapping) and brace/`fnmatchcase` glob matching before rule evaluation to block secret reads (`.env*`, SSH keys including `.ssh/*`, cloud/package credentials) while allowing safe template files (`.env.example`, `.env.sample`, `.env.template`).
  - Blocks environment/credential dumps (`env`, `printenv`, `export -p`, `declare -p`, `set`, `compgen -v`, `/proc/*/environ`, PowerShell `Env:`, `os.environ`, `process.env`) and expansions of secret-named variables (`$GITHUB_TOKEN`, `$OPENAI_API_KEY`, `$env:...`, `${!...}`), including `printenv HOME`/`USER` while keeping non-sensitive diagnostics (`env --help`, `printenv PATH`).
  - Uses `shlex` command tokenization to block recursive/force deletion of critical roots/home paths (including quoted `"$HOME"`, `"$USERPROFILE"`, `~`, `/`, `.`, `..`, workspace ancestors, system directories `/etc`, `/usr`, `/bin`, `/var`, `xargs rm`, `shutil.rmtree`, and `rsync --delete`), dangerous wrappers (`busybox`, `toybox`, `timeout`, `nice`, `doas`, `pkexec`), and force pushes/deletes (`-f`, `-uf`, `--force`, `--mirror`, `:branch`, `+refspec`, bare `--force-with-lease` on `main`).
  - Blocks inline interpreter code execution bypasses (`python -c`/`-W ... -c`/`-m`, `node -e`/`-p`/`-r`, `ruby -e`, `perl -e`, `php -r`, `deno eval`, `osascript -e`, `awk`, `sed`, heredocs/herestrings invoking `os.system`/`subprocess`/`child_process`/`fs`/`shutil`/`eval`/`exec`/`__import__`/`getattr`, dynamic module imports, or reading sensitive OS/secret files), network socket tools (`nc`, `ncat`, `socat`, `telnet`, `/dev/tcp`), download-then-execute chains (`curl -o ... && bash ...`), empty stdin or unhandled exceptions (`exit 2`), commands > `20,000` chars, and subdirectory `cwd` quarantine bypasses while scanning MCP `Arguments.command` and nested arguments recursively.
  - Blocks invisible Unicode/bidi characters (`U+200B`, `U+202E`, `U+FEFF`, tag chars) in paths, arguments, and shell commands; blocks unrestricted root-wide `Grep`/`Glob`/`grep`/`rg` scans on `.` or outside paths unless narrowed by a safe code extension/type filter; and blocks SSRF targets (`localhost`, RFC1918, `169.254.169.254`, obfuscated hex/int/octal IPs, `file://`) and DNS-resolved private/loopback/link-local IPs in `WebFetch` and `rk_mcp.py`.
- **Anti-Tamper Self-Protection & Independent Drift Lockdown**: Protects all 7 host hook configs (`.claude/settings.json`, `.agents/hooks.json`, `.cursor/hooks.json`, etc.), kernel directories (`.claude`, `.agents`, `.rk`, etc. against `mv`/`cp`/`rm`/`chmod`/`git mv`), mutating `git stash`/`git apply`/`patch`/`git config` hooks, MCP manifests (`.mcp.json`, `.agents/mcp_config.json`, `.cursor/mcp.json`), rules, `rk_*.py` scripts, `.rk/` state/lockfiles, `rk_discover.py --mode lock`, and `install.py --uninstall` from agent tampering. `rk_discover.py --mode audit` (`SessionStart`) writes `.rk/KERNEL_TAMPERED` on drift, `rk_judge.py` (`Stop`) independently flags `.rk/KERNEL_TAMPERED`, `rk_gate.py` enforces missing lockfiles, `.rk/KERNEL_TAMPERED`, `gate_sha256`, and locked entry hashes, and `install.py --lock-readonly` optionally locks installed enforcement files `0444` at the OS level.
- **Zero-Skip & Anti-Tamper (`rk_reqs.py`, `rk_verify.py`, `rk_state.py`)**: Tracks explicit prompt requirements and negative constraints before allowing completion, detects hollow/assertionless tests and test-stripping diffs, and enforces Git checkpoint rollback on repeated failures.
- **Automatic 6-pillar self-judgment (`rk_judge.py`)**: Audits workspace security hygiene (exposed `.env`, lockfile drift/CRLF, tampered markers, quarantined items), static code/JS quality, hollow/failing tests, requirements completeness, contract/link integrity, and CI/media craft automatically (`--strict-10`).

## Maintainer Override & Platform Hook Notes

- **`RK_ALLOW_KERNEL_SELF_EDIT=1`**: Host-only environment variable reserved for maintainers intentionally updating kernel source files in the repository. Inline shell overrides (`RK_ALLOW_KERNEL_SELF_EDIT=1 ...`) are blocked by `rk_gate.py`.
- **Windows `python` vs. `python3`**: Raw POSIX templates in this repo use `python3` for macOS/Linux compatibility. On Windows—where `python3` is often absent or points to a Microsoft Store stub and `onFailure: block` would fail closed—always install via `python install.py --target <project> --platforms all`, which automatically normalizes hook commands to `python` and warns in `--doctor` (`windows_python3_warning`) if stale `python3` entries remain.

## Scope & Honest Limitations

- Static PreTool hook inspection and inline-code pattern checks are strong deterministic defense-in-depth guardrails, **not** an OS-level kernel sandbox. Do not store production credentials plaintext inside an agent-accessible workspace, and pair runtime hooks with OS/container isolation and least-privilege tokens whenever running untrusted binaries or scripts.
- **Self-hash boundary**: `rk_gate.py`'s `gate_sha256` and locked-entry checks detect external edits, deleted lockfiles, and copied workspaces, whereas a process that has OS write permission to patch `rk_gate.py` directly on disk could bypass its own in-process check. Independent session checks run in `rk_discover.py` (`SessionStart`) and `rk_judge.py` (`Stop`), and full tamper-resistance requires making `.agents/`, `.claude/`, `.cursor/`, and `.rk/capabilities.lock.json` read-only at the OS/container level (e.g. `python install.py --target <project> --platforms all --lock-readonly`, `chmod a-w`, separate UID, or read-only mount).

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories at:

- `https://github.com/8xJwd/reliability-kernel-core/security/advisories/new`

Do **not** open public GitHub issues for unpatched vulnerabilities, credential exposure reports, or bypass payloads. Include reproduction steps, affected script/platform, and expected vs. observed behavior.
