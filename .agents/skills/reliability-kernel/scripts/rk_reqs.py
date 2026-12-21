#!/usr/bin/env python3
"""
rk_reqs.py — Zero-Skip Requirements & Negative Constraints Tracker (v1.0.0).
Stores captured prompt hash, verbatim prompt, mode, and explicit REQ-01..N items in
.rk/requirements.json. Python 3.10+ stdlib only. Clean JSON on stdout, logs on stderr.
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import fnmatch
import hashlib
import importlib
import io
import json
import os
import posixpath
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

VALID_REQ_TYPES = ("feature", "constraint", "negative_constraint", "ui", "format")
VALID_REQ_STATUSES = ("pending", "verified", "deferred_by_user", "escalated")
REQ_ID_RX = re.compile(r"^REQ-\d+$", re.IGNORECASE)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    delays = (0.02, 0.05, 0.1, 0.2)
    for idx, delay in enumerate(delays):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if idx == len(delays) - 1:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            time.sleep(delay)


def _classify_prompt_mode(prompt: str) -> str:
    script_dir = str(Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    try:
        rk_router = importlib.import_module("rk_router")
        _dom, path_mode, _eff = rk_router.classify(prompt)
        return "FAST_PATH" if path_mode == "FAST_PATH" else "SLOW_PATH"
    except Exception:
        return "SLOW_PATH"


def requirements_path(workspace: Path) -> Path:
    return workspace.resolve() / ".rk" / "requirements.json"


def contract_path(workspace: Path) -> Path:
    return workspace.resolve() / ".rk" / "contract.json"


def spec_md_path(workspace: Path) -> Path:
    return workspace.resolve() / ".rk" / "SPEC.md"


def load_contract(workspace: Path) -> dict[str, Any] | None:
    p = contract_path(workspace)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _norm_rel(raw: str) -> str:
    norm = posixpath.normpath(raw.strip().replace("\\", "/"))
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _match_path_rule(rel: str, rule: str) -> bool:
    norm_rel = _norm_rel(rel)
    norm_rule = _norm_rel(rule)
    if not norm_rule:
        return False
    if norm_rule.endswith("/"):
        return norm_rel.startswith(norm_rule) or norm_rel == norm_rule.rstrip("/")
    if any(ch in norm_rule for ch in "*?[]"):
        return fnmatch.fnmatch(norm_rel, norm_rule)
    return norm_rel == norm_rule or norm_rel.startswith(norm_rule + "/")


def _collect_git_changed_files(workspace: Path) -> list[str]:
    ws = workspace.resolve()
    files: set[str] = set()
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain", "-uall"],
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if len(line) < 4:
                    continue
                entry = line[3:].strip()
                if " -> " in entry:
                    entry = entry.split(" -> ", 1)[1].strip()
                entry = entry.strip('"')
                if entry:
                    norm = _norm_rel(entry)
                    if not norm.startswith(".rk/"):
                        files.add(norm)
            return sorted(files)
    except (OSError, subprocess.SubprocessError):
        pass
    return sorted(files)


def _symbol_exists_in_file(fpath: Path, sym: str) -> bool:
    try:
        text = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if fpath.suffix.lower() in (".py", ".pyi"):
        try:
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ) and node.name == sym:
                    return True
                if isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == sym:
                            return True
                if (
                    isinstance(node, ast.AnnAssign)
                    and isinstance(node.target, ast.Name)
                    and node.target.id == sym
                ):
                    return True
        except SyntaxError:
            pass
    return bool(re.search(rf"\b(?:def|class|function|const|let|var)\s+{re.escape(sym)}\b", text))


def _symbol_exists(workspace: Path, spec: str) -> bool:
    ws = workspace.resolve()
    clean = spec.strip()
    if not clean:
        return True
    if ":" in clean:
        rel_part, sym = clean.split(":", 1)
        rel_part = _norm_rel(rel_part)
        sym = sym.strip()
        if not sym:
            return False
        cand = (ws / rel_part).resolve()
        if not cand.is_relative_to(ws) or not cand.is_file():
            return False
        return _symbol_exists_in_file(cand, sym)
    # Global search across non-hidden source files
    for fp in ws.rglob("*"):
        if not fp.is_file():
            continue
        if any(part.startswith(".") or part == "__pycache__" or part == "node_modules" for part in fp.relative_to(ws).parts):
            continue
        if fp.suffix.lower() not in (".py", ".pyi", ".js", ".ts", ".tsx", ".jsx", ".html"):
            continue
        if _symbol_exists_in_file(fp, clean):
            return True
    return False


def render_spec_md(workspace: Path) -> str:
    """Render ultra-compact human-readable .rk/SPEC.md view (<= 35 lines)."""
    contract = load_contract(workspace)
    reqs_doc = load_requirements(workspace)
    lines: list[str] = ["# RK SPEC (auto-generated — do not edit)", ""]
    if contract is not None:
        goal = str(contract.get("goal") or "").strip().replace("\n", " ")[:140]
        locked = "LOCKED" if contract.get("locked", True) else "UNLOCKED"
        lines.append(f"**Status:** {locked} · **Source:** `.rk/contract.json`")
        if goal:
            lines.append(f"**Goal:** {goal}")
        allowed = [str(x) for x in (contract.get("allowed_paths") or []) if str(x).strip()]
        if allowed:
            lines.append(f"- Allowed: {', '.join(f'`{a}`' for a in allowed[:6])}")
        forb_p = [str(x) for x in (contract.get("forbidden_paths") or []) if str(x).strip()]
        if forb_p:
            lines.append(f"- Forbidden paths: {', '.join(f'`{f}`' for f in forb_p[:6])}")
        forb_rx = [str(x) for x in (contract.get("forbidden_patterns") or []) if str(x).strip()]
        if forb_rx:
            lines.append(f"- Forbidden patterns: {', '.join(f'`{p}`' for p in forb_rx[:6])}")
        req_sym = [str(x) for x in (contract.get("required_symbols") or []) if str(x).strip()]
        if req_sym:
            lines.append(f"- Required symbols: {', '.join(f'`{s}`' for s in req_sym[:6])}")
    else:
        lines.append("**Status:** NO CONTRACT (requirements-only view)")

    reqs = (reqs_doc or {}).get("requirements") if isinstance(reqs_doc, dict) else None
    if isinstance(reqs, list) and reqs:
        lines.append("")
        lines.append("## Requirements")
        max_reqs = max(1, 35 - len(lines) - 1)
        for item in reqs[:max_reqs]:
            if not isinstance(item, dict):
                continue
            mark = "x" if str(item.get("status", "")).lower() == "verified" else " "
            rid = str(item.get("id", "REQ"))
            rtype = str(item.get("type", "feature"))
            txt = str(item.get("text", "")).replace("\n", " ").strip()[:100]
            lines.append(f"- [{mark}] `{rid}` ({rtype}): {txt}")
        if len(reqs) > max_reqs:
            lines.append(f"- ... (+{len(reqs) - max_reqs} more in `.rk/requirements.json`)")
    return "\n".join(lines[:35]) + "\n"


def set_contract(
    workspace: Path,
    *,
    goal: str,
    allowed_paths: list[str] | None = None,
    forbidden_paths: list[str] | None = None,
    forbidden_patterns: list[str] | None = None,
    required_symbols: list[str] | None = None,
    lock: bool = True,
) -> dict[str, Any]:
    """Write locked .rk/contract.json atomically and regenerate compact .rk/SPEC.md."""
    clean_goal = goal.strip()
    if not clean_goal:
        raise ValueError("Contract goal cannot be empty.")
    doc: dict[str, Any] = {
        "schema_version": "1.0.0",
        "goal": clean_goal,
        "allowed_paths": [_norm_rel(x) for x in (allowed_paths or []) if x.strip()],
        "forbidden_paths": [_norm_rel(x) for x in (forbidden_paths or []) if x.strip()],
        "forbidden_patterns": [x.strip() for x in (forbidden_patterns or []) if x.strip()],
        "required_symbols": [x.strip() for x in (required_symbols or []) if x.strip()],
        "locked": bool(lock),
        "updated_at_utc": _utc_now(),
    }
    _atomic_write_json(contract_path(workspace), doc)
    spec_text = render_spec_md(workspace)
    sp = spec_md_path(workspace)
    sp.parent.mkdir(parents=True, exist_ok=True)
    sp.write_text(spec_text, encoding="utf-8", newline="\n")
    return doc


def verify_contract(
    workspace: Path,
    *,
    changed_files: list[str] | None = None,
) -> dict[str, Any]:
    """Deterministically enforce .rk/contract.json against changed files & workspace AST."""
    contract = load_contract(workspace)
    if contract is None:
        return {
            "status": "PASS",
            "passed": True,
            "contract_present": False,
            "violations": [],
            "checked_files": [],
        }

    ws = workspace.resolve()
    raw_files = (
        changed_files if changed_files is not None else _collect_git_changed_files(ws)
    )
    checked = sorted({_norm_rel(f) for f in raw_files if str(f).strip()})
    violations: list[str] = []

    allowed = [str(x) for x in (contract.get("allowed_paths") or []) if str(x).strip()]
    forbidden_paths = [
        str(x) for x in (contract.get("forbidden_paths") or []) if str(x).strip()
    ]
    forbidden_patterns = [
        str(x) for x in (contract.get("forbidden_patterns") or []) if str(x).strip()
    ]
    required_symbols = [
        str(x) for x in (contract.get("required_symbols") or []) if str(x).strip()
    ]

    for rel in checked:
        if any(_match_path_rule(rel, rule) for rule in forbidden_paths):
            violations.append(f"Forbidden path modified: '{rel}'")
        if allowed and not any(_match_path_rule(rel, rule) for rule in allowed):
            violations.append(f"Out-of-scope path modified (not in allowed_paths): '{rel}'")

    # Scan touched files (or allowed_paths if no explicit changed files) for forbidden patterns
    scan_targets = list(checked)
    if not scan_targets and allowed:
        for rule in allowed:
            cand = (ws / rule).resolve()
            if cand.is_relative_to(ws) and cand.is_file():
                scan_targets.append(_norm_rel(rule))

    compiled_pats: list[tuple[str, re.Pattern[str]]] = []
    for pat in forbidden_patterns:
        try:
            compiled_pats.append((pat, re.compile(pat, re.IGNORECASE)))
        except re.error:
            compiled_pats.append((pat, re.compile(re.escape(pat), re.IGNORECASE)))

    for rel in sorted(set(scan_targets)):
        cand = (ws / rel).resolve()
        if not cand.is_relative_to(ws) or not cand.is_file():
            continue
        try:
            content = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for pat_str, rx in compiled_pats:
            if rx.search(content):
                violations.append(f"Forbidden pattern '{pat_str}' found in '{rel}'")

    for sym_spec in required_symbols:
        if not _symbol_exists(ws, sym_spec):
            violations.append(f"Required symbol missing: '{sym_spec}'")

    passed = not violations
    return {
        "status": "PASS" if passed else "FAIL",
        "passed": passed,
        "contract_present": True,
        "violations": violations,
        "checked_files": sorted(set(scan_targets)),
    }


def load_requirements(workspace: Path) -> dict[str, Any] | None:
    p = requirements_path(workspace)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def capture_prompt(
    workspace: Path, prompt: str, mode: str | None = None
) -> dict[str, Any]:
    """Capture prompt idempotently by sha256 without overwriting active decomposition."""
    clean_prompt = prompt.strip()
    digest = hashlib.sha256(clean_prompt.encode("utf-8", errors="replace")).hexdigest()
    eff_mode = mode if mode in ("FAST_PATH", "SLOW_PATH") else _classify_prompt_mode(clean_prompt)
    existing = load_requirements(workspace)
    if existing is not None and existing.get("prompt_sha256") == digest:
        if mode in ("FAST_PATH", "SLOW_PATH") and existing.get("mode") != mode:
            existing["mode"] = mode
            existing["updated_at_utc"] = _utc_now()
            _atomic_write_json(requirements_path(workspace), existing)
        return existing

    doc: dict[str, Any] = {
        "schema_version": "1.0.0",
        "prompt_sha256": digest,
        "verbatim_prompt": clean_prompt,
        "mode": eff_mode,
        "decomposed": False,
        "updated_at_utc": _utc_now(),
        "requirements": [],
    }
    _atomic_write_json(requirements_path(workspace), doc)
    return doc


def add_requirement(workspace: Path, req_type: str, text: str) -> dict[str, Any]:
    norm_type = req_type.strip().lower()
    if norm_type not in VALID_REQ_TYPES:
        raise ValueError(f"Invalid requirement type '{req_type}'; expected {VALID_REQ_TYPES}")
    clean_text = text.strip()
    if not clean_text:
        raise ValueError("Requirement text cannot be empty.")

    doc = load_requirements(workspace)
    if doc is None:
        doc = {
            "schema_version": "1.0.0",
            "prompt_sha256": "",
            "verbatim_prompt": "",
            "mode": "SLOW_PATH",
            "decomposed": True,
            "updated_at_utc": _utc_now(),
            "requirements": [],
        }

    reqs = doc.get("requirements")
    if not isinstance(reqs, list):
        reqs = []
        doc["requirements"] = reqs
    used_nums = []
    for item in reqs:
        if isinstance(item, dict):
            m = re.match(r"^REQ-(\d+)$", str(item.get("id", "")).upper())
            if m:
                used_nums.append(int(m.group(1)))
    next_num = max(used_nums, default=0) + 1
    entry = {
        "id": f"REQ-{next_num:02d}",
        "type": norm_type,
        "text": clean_text,
        "status": "pending",
        "evidence": "",
    }
    reqs.append(entry)
    doc["decomposed"] = True
    doc["updated_at_utc"] = _utc_now()
    _atomic_write_json(requirements_path(workspace), doc)
    return entry


def resolve_requirement(
    workspace: Path, req_id: str, status: str, evidence: str
) -> dict[str, Any]:
    norm_id = req_id.strip().upper()
    if not REQ_ID_RX.fullmatch(norm_id):
        raise ValueError(f"Invalid requirement ID '{req_id}'; expected REQ-01..N.")
    norm_status = status.strip().lower()
    if norm_status not in VALID_REQ_STATUSES:
        raise ValueError(
            f"Invalid status '{status}'; expected {VALID_REQ_STATUSES}"
        )
    clean_ev = evidence.strip()
    if norm_status == "verified" and not clean_ev:
        raise ValueError("Status 'verified' requires non-empty evidence.")

    doc = load_requirements(workspace)
    if doc is None or not isinstance(doc.get("requirements"), list):
        raise ValueError("No .rk/requirements.json found to resolve.")

    for item in doc["requirements"]:
        if isinstance(item, dict) and str(item.get("id", "")).upper() == norm_id:
            item["status"] = norm_status
            item["evidence"] = clean_ev
            doc["updated_at_utc"] = _utc_now()
            _atomic_write_json(requirements_path(workspace), doc)
            return item
    raise ValueError(f"Requirement ID '{norm_id}' not found.")


def check_requirements_gate(workspace: Path) -> tuple[bool, str]:
    """Return (passed, reason) enforcing Zero-Skip on SLOW_PATH tasks."""
    doc = load_requirements(workspace)
    if doc is None:
        return True, ""
    if str(doc.get("mode", "")).upper() == "FAST_PATH":
        return True, ""
    if not bool(doc.get("decomposed")):
        return (
            False,
            "Zero-Skip Gate: prompt not decomposed in .rk/requirements.json. "
            "Run rk_reqs.py --add <type> \"<requirement>\" before finishing.",
        )
    reqs = doc.get("requirements")
    if not isinstance(reqs, list) or not reqs:
        return (
            False,
            "Zero-Skip Gate: .rk/requirements.json has 0 requirements; add REQ-01..N first.",
        )
    pending = [
        str(r.get("id"))
        for r in reqs
        if isinstance(r, dict) and str(r.get("status", "")).lower() == "pending"
    ]
    if pending:
        return (
            False,
            f"Zero-Skip Gate: unresolved pending requirement(s) {pending}. "
            "Resolve via rk_reqs.py --resolve REQ-XX verified \"<evidence>\".",
        )
    missing_ev = [
        str(r.get("id"))
        for r in reqs
        if isinstance(r, dict)
        and str(r.get("status", "")).lower() == "verified"
        and not str(r.get("evidence", "")).strip()
    ]
    if missing_ev:
        return (
            False,
            f"Zero-Skip Gate: verified requirement(s) {missing_ev} missing non-empty evidence.",
        )
    if load_contract(workspace) is not None:
        cres = verify_contract(workspace)
        if not cres["passed"]:
            return (
                False,
                f"Contract Gate FAIL: {'; '.join(cres['violations'][:5])}",
            )
    return True, ""


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="reliability-kernel Zero-Skip Requirements Tracker (v1.0.0)"
    )
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--capture", help="Capture prompt idempotently by sha256")
    parser.add_argument("--mode", choices=("FAST_PATH", "SLOW_PATH"), default=None)
    parser.add_argument(
        "--add",
        nargs=2,
        metavar=("TYPE", "TEXT"),
        help=f"Add requirement ({', '.join(VALID_REQ_TYPES)})",
    )
    parser.add_argument(
        "--resolve",
        nargs=3,
        metavar=("REQ_ID", "STATUS", "EVIDENCE"),
        help=f"Resolve requirement ({', '.join(VALID_REQ_STATUSES)})",
    )
    parser.add_argument("--list", action="store_true", help="Print .rk/requirements.json")
    parser.add_argument("--clear", action="store_true", help="Remove .rk/requirements.json")
    parser.add_argument("--set-contract", default=None, help="Goal string or JSON object for .rk/contract.json")
    parser.add_argument("--allowed-paths", nargs="*", default=None, help="Allowed relative file paths/globs")
    parser.add_argument("--forbidden-paths", nargs="*", default=None, help="Forbidden relative file paths/globs")
    parser.add_argument("--forbidden-patterns", nargs="*", default=None, help="Forbidden regex/text patterns")
    parser.add_argument("--required-symbols", nargs="*", default=None, help="Required file.py:symbol or symbol")
    parser.add_argument("--verify-contract", action="store_true", help="Verify workspace against .rk/contract.json")
    parser.add_argument("--changed-files", nargs="*", default=None, help="Explicit changed files list for --verify-contract")
    parser.add_argument("--render-spec", action="store_true", help="Regenerate and print compact .rk/SPEC.md")
    parser.add_argument("--brief", action="store_true", help="Emit compact status output")
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    try:
        if args.set_contract is not None:
            raw_c = args.set_contract.strip()
            if raw_c.startswith("{"):
                parsed_c = json.loads(raw_c)
                if not isinstance(parsed_c, dict):
                    raise ValueError("--set-contract JSON must be an object.")
                c_doc = set_contract(
                    ws,
                    goal=str(parsed_c.get("goal", "")),
                    allowed_paths=list(parsed_c.get("allowed_paths") or args.allowed_paths or []),
                    forbidden_paths=list(parsed_c.get("forbidden_paths") or args.forbidden_paths or []),
                    forbidden_patterns=list(parsed_c.get("forbidden_patterns") or args.forbidden_patterns or []),
                    required_symbols=list(parsed_c.get("required_symbols") or args.required_symbols or []),
                    lock=bool(parsed_c.get("locked", True)),
                )
            else:
                c_doc = set_contract(
                    ws,
                    goal=raw_c,
                    allowed_paths=args.allowed_paths,
                    forbidden_paths=args.forbidden_paths,
                    forbidden_patterns=args.forbidden_patterns,
                    required_symbols=args.required_symbols,
                )
            if args.brief:
                print(f"CONTRACT_OK locked={c_doc['locked']} spec=.rk/SPEC.md")
            else:
                print(json.dumps(c_doc, indent=2, ensure_ascii=False))
            return 0
        if args.verify_contract:
            vres = verify_contract(ws, changed_files=args.changed_files)
            if args.brief:
                if vres["passed"]:
                    print(f"CONTRACT_PASS checked={len(vres['checked_files'])}")
                else:
                    print(f"CONTRACT_FAIL violations={len(vres['violations'])} | {'; '.join(vres['violations'][:3])}")
            else:
                print(json.dumps(vres, indent=2, ensure_ascii=False))
            return 0 if vres["passed"] else 1
        if args.render_spec:
            spec_txt = render_spec_md(ws)
            sp = spec_md_path(ws)
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(spec_txt, encoding="utf-8", newline="\n")
            print(spec_txt, end="")
            return 0
        if args.clear:
            p = requirements_path(ws)
            p.unlink(missing_ok=True)
            print(json.dumps({"cleared": True}))
            return 0
        if args.capture is not None:
            doc = capture_prompt(ws, args.capture, mode=args.mode)
            print(json.dumps(doc, indent=2, ensure_ascii=False))
            return 0
        if args.add is not None:
            entry = add_requirement(ws, args.add[0], args.add[1])
            print(json.dumps({"added": entry}, indent=2, ensure_ascii=False))
            return 0
        if args.resolve is not None:
            item = resolve_requirement(ws, args.resolve[0], args.resolve[1], args.resolve[2])
            print(json.dumps({"resolved": item}, indent=2, ensure_ascii=False))
            return 0
        if args.list:
            loaded_doc = load_requirements(ws)
            print(
                json.dumps(
                    loaded_doc
                    if loaded_doc is not None
                    else {"exists": False, "requirements": []},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
    except ValueError as exc:
        print(f"rk_reqs error: {exc}", file=sys.stderr)
        print(json.dumps({"error": str(exc)}))
        return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
