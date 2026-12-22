#!/usr/bin/env python3
"""
rk_mcp.py — Optional Zero-Dependency Stdio MCP Server for reliability-kernel (v1.0.0).
Exposes strictly-typed tools (rk_preflight, rk_context, rk_ground, rk_verify, rk_state) over JSON-RPC 2.0
using Python 3.10+ stdlib only. Supports both Content-Length framing and JSONL stdio.
"""
from __future__ import annotations

import argparse
import importlib
import io
import ipaddress
import json
import os
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent


def _load_sibling(mod_name: str) -> Any:
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    return importlib.import_module(mod_name)


TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "rk_preflight",
        "description": "Route task into tier, domain rubric, AST repo_map, and verified lessons.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Concise summary of the user request."},
                "budget": {"type": "integer"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "rk_verify",
        "description": "Run deterministic domain oracle (code, ui, critical) and write receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": ["code", "ui", "critical"],
                },
                "target": {"type": "string"},
                "mutate": {"type": "boolean"},
                "brief": {"type": "boolean"},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "rk_state",
        "description": "Query milestone state or execute record_failure, rollback_and_brief, or mark_pass.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "record_failure", "rollback_and_brief", "mark_pass"],
                },
                "milestone_id": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "rk_context",
        "description": "Surgical AST context slicer & budgeted repo-map indexer to cut token cost.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["map", "slice", "symbol", "deps", "changed", "callers"],
                },
                "query": {"type": "string"},
                "budget_tokens": {"type": "integer"},
                "specs": {"type": "array", "items": {"type": "string"}},
                "name": {"type": "string"},
                "kind": {
                    "type": "string",
                    "enum": ["all", "function", "class", "method", "const"],
                },
            },
            "required": ["action"],
        },
    },
    {
        "name": "rk_ground",
        "description": "Deterministic anti-hallucination verifier for code imports/kwargs, cited paths/claims, and CLI flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["check_code", "check_claim", "check_cli"],
                },
                "files": {"type": "array", "items": {"type": "string"}},
                "use_diff": {"type": "boolean"},
                "strict_deps": {"type": "boolean"},
                "text": {"type": "string"},
                "require_receipt": {"type": "boolean"},
                "command": {"type": "string"},
            },
            "required": ["action"],
        },
    },
]


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    check_ip = getattr(ip, "ipv4_mapped", None) or ip
    return bool(
        check_ip.is_private
        or check_ip.is_loopback
        or check_ip.is_link_local
        or check_ip.is_reserved
        or check_ip.is_multicast
        or check_ip.is_unspecified
        or str(check_ip) == "100.100.100.200"
    )


def _validate_target(ws: Path, target: str, allow_urls: bool = False) -> str | None:
    if not target:
        return None
    rk_gate = _load_sibling("rk_gate")
    low_t = target.strip().lower()
    if low_t.startswith(("http://", "https://")):
        if not allow_urls:
            return f"URL target not allowed for file mode: {target}"
        url_err = rk_gate._check_url_security("WebFetch", {"url": target})
        if url_err:
            return str(url_err)
        parsed = urllib.parse.urlparse(target.strip())
        host = (parsed.hostname or "").strip()
        if host:
            try:
                infos = socket.getaddrinfo(host, None)
                for _fam, _st, _pr, _cn, sockaddr in infos:
                    ip_raw = str(sockaddr[0]).split("%", 1)[0]
                    if _is_non_public_ip(ip_raw):
                        return f"Blocked SSRF resolved private/loopback IP ({ip_raw}) for: {target}"
            except OSError:
                pass
        return None
    if low_t.startswith(("file://", "ftp://", "gopher://", "dict://", "data:", "javascript:")):
        return "Use workspace-relative paths instead of unsafe URIs."
    ws_real = ws.resolve()
    p = Path(target)
    cand = p.resolve() if p.is_absolute() else (ws_real / p).resolve()
    norm = target.replace("\\", "/")
    cand_posix = cand.as_posix()
    if rk_gate._is_secret_path_str(norm) or rk_gate._is_secret_path_str(cand_posix):
        return f"Blocked access to protected secret path: {target}"
    if not cand.is_relative_to(ws_real):
        return f"Target escapes workspace root: {target}"
    return None


def _call_rk_preflight(args: dict[str, Any], ws: Path) -> tuple[str, bool]:
    query = str(args.get("query") or "").strip()
    if not query:
        return json.dumps({"error": "query is required"}), True
    rk_router = _load_sibling("rk_router")
    manifest = rk_router._maybe_preflight(ws, "workspace")
    decision = rk_router.route(
        query,
        manifest,
        workspace=ws,
        budget=int(args.get("budget") or 700),
    )
    compact = rk_router._compact_cli_view(query, decision)
    return json.dumps(compact, separators=(",", ":"), ensure_ascii=False), False


def _call_rk_verify(args: dict[str, Any], ws: Path) -> tuple[str, bool]:
    domain = str(args.get("domain") or "code")
    target = str(args.get("target") or ".")
    brief = bool(args.get("brief", True))

    err = _validate_target(ws, target, allow_urls=False)
    if err:
        return json.dumps({"error": err}), True

    rk_ver = _load_sibling("rk_verify")
    rk_gate = _load_sibling("rk_gate")
    if domain == "code":
        res = rk_ver.verify_code(ws, target, mutate=bool(args.get("mutate", False)))
    elif domain == "ui":
        res = rk_ver.verify_ui(ws, target)
    elif domain == "critical":
        res = rk_ver.verify_critical(ws, target)
    else:
        return json.dumps({"error": f"Unknown domain: {domain}"}), True

    import datetime as dt

    receipt = {
        "schema_version": "1.0.0",
        "domain": domain,
        "target": target,
        "passed": bool(res.get("passed")),
        "ts_epoch": round(time.time(), 3),
        "workspace_fingerprint": rk_gate.compute_workspace_fingerprint(ws),
        "verified_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    rk_ver._atomic_write_text(ws / ".rk" / "last_verify.json", json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    brief_msg = rk_ver.brief_report(res)
    first_fail = next(
        (ln[2:].strip() for ln in brief_msg.splitlines()[1:] if ln.strip().startswith("- ")),
        brief_msg.splitlines()[0] if brief_msg else "",
    )
    rk_ver.record_verification_outcome(ws, domain, bool(res.get("passed")), first_fail)
    return (brief_msg if brief else json.dumps(res, ensure_ascii=False)), False


def _call_rk_state(args: dict[str, Any], ws: Path) -> tuple[str, bool]:
    action = str(args.get("action") or "status")
    mid = str(args.get("milestone_id") or "")
    reason = str(args.get("reason") or "Oracle verification failed")
    cmd = [sys.executable, str(SCRIPT_DIR / "rk_state.py"), "--workspace", str(ws)]
    if action == "status":
        cmd.append("--status")
    elif action == "record_failure":
        if not mid:
            return json.dumps({"error": "milestone_id required"}), True
        cmd.extend(["--record-failure", mid, "--reason", reason])
    elif action == "rollback_and_brief":
        if not mid:
            return json.dumps({"error": "milestone_id required"}), True
        cmd.extend(["--rollback-and-brief", mid])
    elif action == "mark_pass":
        if not mid:
            return json.dumps({"error": "milestone_id required"}), True
        cmd.extend(["--mark-pass", mid])
    else:
        return json.dumps({"error": f"Unsupported action: {action}"}), True

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    out = (proc.stdout or proc.stderr or "{}").strip()
    is_err = proc.returncode not in (0, 2, 3)
    return out, is_err


def _call_rk_context(args: dict[str, Any], ws: Path) -> tuple[str, bool]:
    rk_ctx = _load_sibling("rk_context")
    action = str(args.get("action") or "map").strip()
    if action == "map":
        res = rk_ctx.repo_map(
            ws,
            query=str(args.get("query") or ""),
            budget_tokens=int(args.get("budget_tokens") or 1200),
        )
        return json.dumps(res, separators=(",", ":"), ensure_ascii=False), False
    if action == "slice":
        raw_specs = args.get("specs")
        specs = [str(s) for s in raw_specs] if isinstance(raw_specs, list) else []
        if not specs:
            return json.dumps({"error": "specs list is required for action=slice"}), True
        res = rk_ctx.slice_targets(ws, specs)
        return (
            json.dumps(res, separators=(",", ":"), ensure_ascii=False),
            res.get("status") == "FAIL",
        )
    if action == "symbol":
        name = str(args.get("name") or "").strip()
        if not name:
            return json.dumps({"error": "name is required for action=symbol"}), True
        res = rk_ctx.find_symbol(ws, name, kind=str(args.get("kind") or "all"))
        return json.dumps(res, separators=(",", ":"), ensure_ascii=False), False
    if action == "deps":
        res = rk_ctx.list_deps(ws)
        return json.dumps(res, separators=(",", ":"), ensure_ascii=False), False
    if action == "changed":
        res = rk_ctx.changed_context(ws, budget_tokens=int(args.get("budget_tokens") or 1200))
        return json.dumps(res, separators=(",", ":"), ensure_ascii=False), False
    if action == "callers":
        name = str(args.get("name") or "").strip()
        if not name:
            return json.dumps({"error": "name is required for action=callers"}), True
        res = rk_ctx.find_callers(ws, name)
        return json.dumps(res, separators=(",", ":"), ensure_ascii=False), False
    return json.dumps({"error": f"Unsupported action: {action}"}), True


def _call_rk_ground(args: dict[str, Any], ws: Path) -> tuple[str, bool]:
    rk_grd = _load_sibling("rk_ground")
    action = str(args.get("action") or "check_code").strip()
    if action == "check_code":
        raw_files = args.get("files")
        files = [str(f) for f in raw_files] if isinstance(raw_files, list) else None
        res = rk_grd.check_code(
            ws,
            files=files,
            use_diff=bool(args.get("use_diff", False)),
            strict_deps=bool(args.get("strict_deps", False)),
        )
        return (
            json.dumps(res, separators=(",", ":"), ensure_ascii=False),
            res.get("status") != "PASS",
        )
    if action == "check_claim":
        txt = str(args.get("text") or "")
        res = rk_grd.check_claim(
            ws, txt, require_receipt=bool(args.get("require_receipt", False))
        )
        return (
            json.dumps(res, separators=(",", ":"), ensure_ascii=False),
            res.get("status") != "PASS",
        )
    if action == "check_cli":
        cmd = str(args.get("command") or "")
        res = rk_grd.check_cli(ws, cmd)
        return (
            json.dumps(res, separators=(",", ":"), ensure_ascii=False),
            res.get("status") != "PASS",
        )
    return json.dumps({"error": f"Unsupported action: {action}"}), True


def handle_jsonrpc_message(msg: dict[str, Any], ws: Path) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    raw_params = msg.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    if req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "reliability-kernel", "version": "1.0.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        raw_targs = params.get("arguments")
        targs: dict[str, Any] = raw_targs if isinstance(raw_targs, dict) else {}
        try:
            if tname == "rk_preflight":
                txt, is_err = _call_rk_preflight(targs, ws)
            elif tname == "rk_verify":
                txt, is_err = _call_rk_verify(targs, ws)
            elif tname == "rk_state":
                txt, is_err = _call_rk_state(targs, ws)
            elif tname == "rk_context":
                txt, is_err = _call_rk_context(targs, ws)
            elif tname == "rk_ground":
                txt, is_err = _call_rk_ground(targs, ws)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tname}"},
                }
        except Exception as exc:
            txt, is_err = json.dumps({"error": str(exc)}), True
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": txt}], "isError": is_err},
        }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_next_message(stream: Any) -> tuple[dict[str, Any] | None, bool]:
    while True:
        raw_line = stream.readline()
        if not raw_line:
            return None, False
        line_s = raw_line.decode("utf-8", errors="replace").strip()
        if not line_s:
            continue
        if line_s.startswith("{"):
            try:
                obj = json.loads(line_s)
                return (obj if isinstance(obj, dict) else None), False
            except Exception:
                return None, False
        if line_s.lower().startswith("content-length:"):
            length = int(line_s.split(":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            try:
                obj = json.loads(body.decode("utf-8", errors="replace"))
                return (obj if isinstance(obj, dict) else None), True
            except Exception:
                return None, True


def serve_stdio(ws: Path) -> int:
    in_buf = getattr(sys.stdin, "buffer", None)
    out_buf = getattr(sys.stdout, "buffer", None)
    if in_buf is None or out_buf is None:
        return 1
    while True:
        msg, use_lsp = _read_next_message(in_buf)
        if msg is None:
            break
        resp = handle_jsonrpc_message(msg, ws)
        if resp is None:
            continue
        raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        if use_lsp:
            out_buf.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        else:
            out_buf.write(raw + b"\n")
        out_buf.flush()
    return 0


def main() -> int:
    for s in (sys.stdout, sys.stderr):
        if isinstance(s, io.TextIOWrapper):
            s.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="reliability-kernel stdio MCP server v1.0.0")
    parser.add_argument("--workspace", default=os.getcwd())
    args = parser.parse_args()
    ws = Path(args.workspace).resolve()
    return serve_stdio(ws)


if __name__ == "__main__":
    sys.exit(main())
