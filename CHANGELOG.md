# Changelog

All notable changes to **`reliability-kernel-core`** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-14

### Security
- **Multi-Stage PreTool De-Obfuscation Firewall ([`rk_gate.py`](.agents/skills/reliability-kernel/scripts/rk_gate.py))**: Added shell canonicalization (quote/concatenation collapse, ANSI-C/hex/octal/unicode/`chr()`/`fromCharCode` decoding, backslash & PowerShell backtick unescaping, 4-pass inline variable expansion, Base64 UTF-8/UTF-16LE inspection, `rev` reversal, and brace/`fnmatchcase` glob matching) to defeat `.env*` read bypasses while keeping `.env.example`/`.sample`/`.template` readable.
- **Environment & API Key Exfiltration Guard**: Blocked bare `env`, `printenv`, `export -p`, `declare -p`, `set`, `compgen -v`, `/proc/*/environ`, PowerShell `Env:` providers, runtime `os.environ`/`process.env`, and shell expansions of secret-named variables (`$GITHUB_TOKEN`, `$OPENAI_API_KEY`, `$env:*`, `${!...}`), while allowing clean command wrappers like `env PYTHONPATH=. pytest`.
- **7-Host Full Tool Coverage (`Grep`, `Glob`, `WebFetch`, `PowerShell`)**: Broadened `PreToolUse` matchers in [`.claude/settings.json`](.claude/settings.json) and [`.agents/hooks.json`](.agents/hooks.json) to `.*`, added `beforeReadFile` to [`.cursor/hooks.json`](.cursor/hooks.json), and enforced SSRF/scheme/credential checks on `WebFetch`, secret glob checks on `Grep`/`Glob`, symlink resolution on file paths, and fail-closed `toolArgs` parsing.
- **Hardened `rm` & `git push` Guards**: Replaced vulnerable unquoted regexes with `shlex`-tokenized checks blocking `rm -rf "$HOME"`, `"$USERPROFILE"`, `~`, `.`, `/`, and `git push -f` / `-uf` / `--force` / `+refspec` / bare `--force-with-lease` on `main`, while preserving `--force-with-lease` on feature branches.
- **Kernel Anti-Tamper Self-Protection**: Protected all 7 host hook files, rules, kernel `rk_*.py` scripts, lockfiles, `.rk/` state files, `rk_discover.py --mode lock`, `install.py --uninstall`, and inline bypass env vars (`RK_STOP_VERIFY=0`) unless `RK_ALLOW_KERNEL_SELF_EDIT=1` is set in the host environment; removed the workspace-file spoofing bypass on write protection.
- **Adversarial Regression Suite ([`tests/test_security_hardening.py`](tests/test_security_hardening.py))**: Added 160+ red-team bypass payloads and benign developer controls.

## [1.0.0] - 2026-12-12

### Added
- **Clean Pure-Kernel Core Distribution (`v1.0.0`)**: Standalone MIT-licensed distribution containing the 9 stdlib kernel modules (`rk_discover.py`, `rk_gate.py`, `rk_reqs.py`, `rk_router.py`, `rk_vision.py`, `rk_verify.py`, `rk_judge.py`, `rk_mcp.py`, `rk_state.py`), lifecycle installers ([`install.py`](install.py) and [`scripts/install_global_antigravity.py`](scripts/install_global_antigravity.py)), 7-platform hook adapters, modular test suite, and GitHub Actions CI matrix.
- **0-VRAM Universal Vision Bridge ([`scripts/vlm_vision_bridge.py`](scripts/vlm_vision_bridge.py))**: 100% Python 3.10+ stdlib visual verification bridge enabling image inspection, multi-scene temporal defect detection, and verbatim screen OCR even for strictly text-only models (`0/12 → 12/12` live scenes at `0 MB` mandatory local GPU VRAM), covered by `9` unit tests in [`tests/test_vlm_vision_bridge.py`](tests/test_vlm_vision_bridge.py).
- **7/7 AI Host Completion Parity & `--doctor`**: Non-blocking `rk_judge.py --from-hook` across Antigravity ([`.agents/hooks.json`](.agents/hooks.json)), Claude Code ([`.claude/settings.json`](.claude/settings.json)), Gemini CLI ([`.gemini/settings.json`](.gemini/settings.json)), Cursor ([`.cursor/hooks.json`](.cursor/hooks.json)), OpenAI Codex ([`.codex/hooks.json`](.codex/hooks.json)), OpenHands ([`.openhands/hooks.json`](.openhands/hooks.json)), and GitHub Copilot ([`.github/hooks/hooks.json`](.github/hooks/hooks.json)), alongside `install.py --doctor` and multi-host MCP sync.
- **Compact Exact CLI Contract ([`AGENTS.md`](AGENTS.md))**: Always-on core (`1,079 B` `AGENTS.md` + `388 B` `rk-core.md` = `1,467 B` core; `1,478 B` total with `CLAUDE.md`) with exact script directory paths and CLI flags, keeping strict LF (`newline="\n"`) across all installers and adapters.
