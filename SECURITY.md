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
  - Uses fail-closed path/tilde resolution (`_safe_resolve_path`) across Windows, macOS, and Linux so unresolvable `~user` homes (`rm -rf ~postgres`, `ls ~unknown`) deny cleanly (`exit 2`) without crashing; blocks `rm -r`/`-rf` on git-tracked project source root directories (`src`, `lib`, `app`, `tests`, `.git`, tracked modules) while permitting ephemeral cache cleanups (`build`, `dist`, `node_modules`, `.cache`, `__pycache__`); blocks disk formatters (`format`, `mkfs*`, `diskpart`, `fdisk`, `wipefs`, `diskutil`), destructive `chmod`/`chown`/`mv` (`chmod -R 000 /etc`, `mv /etc`), `find -delete/-exec`, `git` history/object destruction (`gc --prune`, `prune`, `update-ref -d`, `reflog expire/delete`, `rebase --root`, `filter-branch`, `filter-repo`, `branch -D main/master`), and force pushes.
  - Enforces a **capability-marker policy for inline execution** (`python -c`, `python - <<EOF`, `node -e`, `perl -e`, `ruby -e`, `php -r`, `deno eval`): benign one-liners are permitted while any payload touching environment access (`os.environ`, `process.env`, `%ENV`, `ENV`), execution (`os.system`, `subprocess`, `child_process`, `exec`, `eval`, backticks), networking (`socket`, `urllib`, `requests`, `fetch`, `net/http`), deletion/writes (`remove`, `unlink`, `rmtree`, `rmSync`, `writeFile`, write-mode `open`), obfuscation/decoding (`base64`, `b64decode`, `chr(`, `fromCharCode`), or protected/secret paths is denied; blocks `eval` and process substitutions (`source <(...)`, `bash <(...)`, `python3 <(...)`), `git remote add/set-url` chained with `git push`, network socket/exfil chains (`nc`, `ncat`, `socat`, `telnet`, `/dev/tcp`, `sftp`, `ftp`, DNS `dig`/`nslookup`), Windows transfer tools (`certutil -urlcache`, `bitsadmin`, `Invoke-WebRequest`/`iwr`, `curl.exe` local-file uploads), commands > `20,000` chars, and empty/malformed hook inputs (`exit 2`).
  - Strips and blocks invisible Unicode/bidi characters (`U+200B`, `U+202E`, `U+FEFF`, tag chars) in paths, MCP arguments (`mcp__*`), and shell commands; blocks root/unscoped grep searches whose pattern targets secrets (`KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `BEGIN.*PRIVATE`, `AKIA`, `ghp_`, `sk-`) or targets `.claude`/`.rk`/`.agents`/`.codex`/kernel files while allowing benign root searches (`grep -rn TODO .`, `rg TODO`, `Grep "TODO"`); and blocks SSRF targets and DNS-resolved private/loopback/link-local IPs in `WebFetch` and `rk_mcp.py`.
- **Anti-Tamper Self-Protection & Pre-Gate Standalone Verifier**: Protects `.claude/`, `.rk/`, `.agents/`, `.codex/`, `.openhands/`, `.cursor/`, `.gemini/`, `.github/hooks/`, `.mcp.json`, hook/MCP configs, rules, and all `rk_*.py` scripts across ALL write/edit tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `mcp__*`) and shell verbs using a **verb-agnostic `realpath`-resolved target check** blocking `mv`, `cp`, `rsync`, `rm`, `chmod`, `chown`, `icacls`, `attrib`, `setfacl`, `unlink`, `git checkout <ref> -- <path>`, `git restore`, `git read-tree`, `git -c core.hooksPath`, `git checkout .`/`restore .`/`reset --merge`, `find -delete/-exec/-ok` reaching protected targets, `unzip -d`, `tar -C/-x`, `sponge`, `ed`, `rk_discover.py --mode lock`, and `install.py --update/--uninstall`. All 7 pre-tool hooks execute the standalone [`rk_verify_gate.py`](.agents/skills/reliability-kernel/scripts/rk_verify_gate.py) hash verifier **before** `rk_gate.py`, and `install.py` enables `--lock-readonly` (`0444` OS read-only lockdown) **by default**.
- **Zero-Skip & Anti-Tamper (`rk_reqs.py`, `rk_verify.py`, `rk_state.py`)**: Tracks explicit prompt requirements and negative constraints before allowing completion, detects hollow/assertionless tests and test-stripping diffs, and enforces Git checkpoint rollback on repeated failures.
- **Automatic 6-pillar self-judgment (`rk_judge.py`)**: Audits workspace security hygiene (exposed `.env`, lockfile drift/CRLF, tampered markers, quarantined items), static code/JS quality, hollow/failing tests, requirements completeness, contract/link integrity, and CI/media craft automatically (`--strict-10`).

## Maintainer Override & Platform Hook Notes

- **`RK_ALLOW_KERNEL_SELF_EDIT=1`**: Host-only environment variable reserved for maintainers intentionally updating kernel source files in the repository. Inline shell overrides (`RK_ALLOW_KERNEL_SELF_EDIT=1 ...`) are blocked by `rk_gate.py`.
- **Uniform Python Runner Across All 7 Platforms**: All hook templates in this repo uniformly use a single runner without mixing `python` and `python3`. During installation (`python install.py --target <project> --platforms all`), every generated adapter (`.claude`, `.agents`, `.cursor`, `.gemini`, `.codex`, `.openhands`, `.github/hooks`) is normalized to the detected host executable (`python` on Windows, `python3` on POSIX), and `--doctor` warns (`windows_python3_warning`) if stale `python3` entries exist on Windows.

## Scope & Honest Limitations

- Static PreTool hook inspection and inline-code pattern checks are strong deterministic defense-in-depth guardrails, **not** an OS-level kernel sandbox. Do not store production credentials plaintext inside an agent-accessible workspace, and pair runtime hooks with OS/container isolation and least-privilege tokens whenever running untrusted binaries or scripts.
- **Standalone integrity boundary**: `rk_verify_gate.py` independently verifies `gate_sha256`, `verify_gate_sha256`, locked manifest hashes, and `.rk/KERNEL_TAMPERED` before invoking `rk_gate.py` (with `rk_discover.py` at `SessionStart` and `rk_judge.py` at `Stop`). Full OS tamper-resistance is enabled by default via `install.py` (`--lock-readonly`, `0444` read-only file protection across enforcement artifacts, opt-out via `--no-lock-readonly`, and auto-unlocked on `--update`/`--uninstall`) or stronger OS/container read-only mounts.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories at:

- `https://github.com/8xJwd/reliability-kernel-core/security/advisories/new`

Do **not** open public GitHub issues for unpatched vulnerabilities, credential exposure reports, or bypass payloads. Include reproduction steps, affected script/platform, and expected vs. observed behavior.
