#!/usr/bin/env python3
"""
rk_reqs.py — Zero-Skip Requirements & Negative Constraints Tracker (v1.0.0).
Stores captured prompt hash, verbatim prompt, mode, and explicit REQ-01..N items in
.rk/requirements.json. Python 3.10+ stdlib only. Clean JSON on stdout, logs on stderr.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib
import io
import json
import os
import re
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
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    try:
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
