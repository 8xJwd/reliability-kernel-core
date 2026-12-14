#!/usr/bin/env python3
"""
rk_mcp.py — Optional Zero-Dependency Stdio MCP Server for reliability-kernel (v0.1).
Exposes strictly-typed tools (rk_preflight, rk_see, rk_verify, rk_state) over JSON-RPC 2.0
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
        "description": "Route task into tier, cognitive posture, visual surface (agent_browser/host_desktop/media_file), and verified lessons.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Concise summary of the user request."},
                "model_vision": {
                    "type": "string",
                    "enum": ["auto", "native-strong", "native-weak", "text-only"],
                },
                "agent_feedback": {"type": "string"},
                "agent_surface": {"type": "string", "enum": ["auto", "browser", "none"]},
            },
            "required": ["query"],
        },
    },
    {
        "name": "rk_see",
        "description": "Inspect web/image/video/live/desktop UI using adaptive foveal vision, --find, motion check, or live --act.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["probe", "web", "image", "video", "desktop", "live"],
                },
                "target": {"type": "string"},
                "detail": {"type": "string", "enum": ["companion", "foveal", "text"]},
                "find": {"type": "string"},
                "actions": {"type": "array", "items": {"type": "object"}},
                "at_sec": {"type": "number"},
                "motion_ms": {"type": "integer"},
                "responsive": {"type": "boolean"},
                "explore": {"type": "boolean"},
                "window_title": {"type": "string"},
                "approve_desktop": {"type": "boolean"},
                "brief": {"type": "boolean"},
            },
            "required": ["mode"],
        },
    },
    {
        "name": "rk_verify",
        "description": "Run deterministic domain oracle (code, ui, game, video, data, writing, critical) and write receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": ["code", "ui", "game", "video", "data", "writing", "critical"],
                },
                "target": {"type": "string"},
                "live": {"type": "boolean"},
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
    manifest_path = ws / ".rk" / "capabilities.manifest.json"
    rk_router._maybe_preflight(ws, manifest_path, "workspace", False)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    decision = rk_router.route(
        query,
        manifest,
        workspace=ws,
        model_vision=str(args.get("model_vision") or "auto"),
        agent_feedback=args.get("agent_feedback"),
        agent_surface=str(args.get("agent_surface") or "auto"),
    )
    compact = rk_router._compact_cli_view(query, decision)
    return json.dumps(compact, separators=(",", ":"), ensure_ascii=False), False


def _call_rk_see(args: dict[str, Any], ws: Path) -> tuple[str, bool]:
    mode = str(args.get("mode") or "").strip()
    target = str(args.get("target") or "").strip()
    detail = str(args.get("detail") or "foveal")
    find_q = args.get("find")
    brief = bool(args.get("brief", True))
    actions = args.get("actions")
    act_json = json.dumps(actions) if isinstance(actions, list) else None

    if mode in ("web", "image", "video") and not target:
        return json.dumps({"error": f"target is required for mode={mode}"}), True
    err = _validate_target(ws, target, allow_urls=(mode == "web"))
    if err:
        return json.dumps({"error": err}), True

    rk_vis = _load_sibling("rk_vision")
    if mode == "probe":
        res = rk_vis.probe_capabilities()
        return json.dumps(res, separators=(",", ":"), ensure_ascii=False), False
    if mode == "web":
        res = rk_vis.perceive_web(
            ws,
            target,
            detail=detail,
            actions_json=act_json,
            responsive=bool(args.get("responsive", False)),
            find_query=str(find_q) if find_q else None,
            motion_ms=int(args.get("motion_ms") or 0),
            explore=bool(args.get("explore", False)),
        )
        h0 = str((res.get("fix_hints") or [""])[0] or res.get("error") or "")
        rk_vis._write_verify_receipt(ws, "web", target, bool(res.get("passed")), summary=h0)
    elif mode == "image":
        res = rk_vis.perceive_image(
            ws, target, detail=detail, find_query=str(find_q) if find_q else None
        )
        h0 = str((res.get("fix_hints") or [""])[0] or res.get("error") or "")
        rk_vis._write_verify_receipt(ws, "image", target, bool(res.get("passed")), summary=h0)
    elif mode == "video":
        at_sec = float(args["at_sec"]) if args.get("at_sec") is not None else None
        res = rk_vis.perceive_video(
            ws,
            target,
            detail=detail,
            find_query=str(find_q) if find_q else None,
            at_sec=at_sec,
        )
        h0 = str((res.get("fix_hints") or [""])[0] or res.get("error") or "")
        rk_vis._write_verify_receipt(ws, "video", target, bool(res.get("passed")), summary=h0)
    elif mode == "live":
        res = rk_vis.read_live_vision(
            ws,
            find_query=str(find_q) if find_q else None,
            stop_watcher=False,
            act_json=act_json,
        )
    elif mode == "desktop":
        wt = args.get("window_title")
        res = rk_vis.perceive_desktop(
            ws,
            window_title=str(wt) if wt else None,
            detail=detail,
            approve_desktop=bool(args.get("approve_desktop", False)),
            find_query=str(find_q) if find_q else None,
        )
    else:
        return json.dumps({"error": f"Unsupported mode: {mode}"}), True

    out_txt = rk_vis.brief_vision_report(res) if brief else json.dumps(res, separators=(",", ":"), ensure_ascii=False)
    return out_txt, False


def _call_rk_verify(args: dict[str, Any], ws: Path) -> tuple[str, bool]:
    domain = str(args.get("domain") or "code")
    target = str(args.get("target") or ".")
    live = bool(args.get("live", False))
    brief = bool(args.get("brief", True))

    err = _validate_target(ws, target, allow_urls=False)
    if err:
        return json.dumps({"error": err}), True

    rk_ver = _load_sibling("rk_verify")
    rk_gate = _load_sibling("rk_gate")
    if domain == "code":
        res = rk_ver.verify_code(ws, target, mutate=bool(args.get("mutate", False)))
    elif domain == "ui":
        res = rk_ver.verify_ui(ws, target, live=live)
    elif domain == "game":
        res = rk_ver.verify_game(ws, target)
    elif domain == "video":
        res = rk_ver.verify_video(ws, target)
    elif domain == "data":
        res = rk_ver.verify_data(ws, target)
    elif domain == "writing":
        res = rk_ver.verify_writing(ws, target)
    elif domain == "critical":
        res = {
            "domain": "critical",
            "passed": True,
            "requires_human_or_evaluator_signoff": True,
            "note": "Enforce --dry-run and explicit human approval before irreversible actions.",
        }
    else:
        return json.dumps({"error": f"Unknown domain: {domain}"}), True

    import datetime as dt

    receipt = {
        "schema_version": "1.0.0",
        "domain": domain,
        "target": target,
        "passed": bool(res.get("passed")),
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
                "serverInfo": {"name": "reliability-kernel", "version": "0.1.0"},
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
            elif tname == "rk_see":
                txt, is_err = _call_rk_see(targs, ws)
            elif tname == "rk_verify":
                txt, is_err = _call_rk_verify(targs, ws)
            elif tname == "rk_state":
                txt, is_err = _call_rk_state(targs, ws)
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
    parser = argparse.ArgumentParser(description="reliability-kernel stdio MCP server v0.1")
    parser.add_argument("--workspace", default=os.getcwd())
    args = parser.parse_args()
    ws = Path(args.workspace).resolve()
    return serve_stdio(ws)


if __name__ == "__main__":
    sys.exit(main())
