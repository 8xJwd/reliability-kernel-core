#!/usr/bin/env python3
"""
rk_state.py — External Durable State, Batched Milestones, and 2-Strike Circuit Breaker (v0.1).
"""
from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

MILESTONE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_KERNEL_PROTECTED_PREFIXES = (
    ".rk/",
    ".agents/",
    ".claude/",
    ".cursor/",
    ".gemini/",
    ".codex/",
    ".openhands/",
    ".github/hooks/",
)
_KERNEL_PROTECTED_FILES = {"AGENTS.md", "CLAUDE.md"}


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_git(ws: Path, *git_args: str) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", *git_args], cwd=str(ws), capture_output=True, text=True, timeout=20
        )
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except Exception as exc:
        return 1, str(exc)


def log_progress(rk_dir: Path, message: str) -> None:
    with (rk_dir / "progress.log").open("a", encoding="utf-8") as f:
        f.write(f"[{utc_now()}] {message}\n")


def load_features(rk_dir: Path) -> dict[str, Any]:
    p = rk_dir / "feature_list.json"
    if not p.is_file():
        raise FileNotFoundError("Missing .rk/feature_list.json; run --init first.")
    loaded = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("Invalid .rk/feature_list.json format.")
    return loaded


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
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


def save_features(rk_dir: Path, data: dict[str, Any]) -> None:
    _atomic_write_text(
        rk_dir / "feature_list.json",
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
    )


def _find_feature(doc: dict[str, Any], mid: str) -> dict[str, Any] | None:
    for f in doc.get("features", []):
        if isinstance(f, dict) and f.get("id") == mid:
            return f
    return None


def _list_untracked(ws: Path) -> list[str]:
    rc, out = run_git(ws, "ls-files", "--others", "--exclude-standard")
    if rc != 0 or not out:
        return []
    kept: list[str] = []
    for line in out.splitlines():
        rel = line.strip().replace("\\", "/")
        if (
            not rel
            or rel == ".rk"
            or rel.startswith(_KERNEL_PROTECTED_PREFIXES)
            or rel in _KERNEL_PROTECTED_FILES
        ):
            continue
        if rel == ".gitignore":
            gi = ws / ".gitignore"
            if gi.is_file() and "# Transient reliability-kernel" in gi.read_text(
                encoding="utf-8", errors="replace"
            ):
                continue
        kept.append(rel)
    return sorted(kept)


def _check_last_verify_not_failed(ws: Path, rk_dir: Path) -> str | None:
    lv = rk_dir / "last_verify.json"
    if not lv.is_file():
        return None
    try:
        doc = json.loads(lv.read_text(encoding="utf-8"))
    except Exception:
        return "Corrupted .rk/last_verify.json; re-run rk_verify.py first."
    if doc.get("passed") is False:
        return "Cannot mark pass while .rk/last_verify.json reports passed=false; re-run rk_verify.py first."
    return None


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="reliability-kernel external state & circuit breaker v0.1"
    )
    parser.add_argument("--workspace", default=".")
    parser.add_argument(
        "--init", metavar="GOAL", help="Initialize external state for a multi-step goal"
    )
    parser.add_argument(
        "--batch-init",
        metavar="GOAL",
        help="Initialize state, register --milestones, and start first milestone in 1 call",
    )
    parser.add_argument(
        "--milestones",
        default="",
        help="Pipe-separated specs 'ID:domain:criteria|ID2:domain:criteria' for --batch-init",
    )
    parser.add_argument("--add-milestone", nargs=3, metavar=("ID", "DOMAIN", "CRITERIA"))
    parser.add_argument(
        "--start", metavar="ID", help="Mark milestone in_progress and record Git checkpoint"
    )
    parser.add_argument(
        "--mark-pass", metavar="ID", help="Mark milestone passes=true after oracle success"
    )
    parser.add_argument(
        "--batch-pass",
        metavar="IDS",
        help="Comma-separated milestone IDs to mark passes=true in 1 call",
    )
    parser.add_argument(
        "--record-failure",
        metavar="ID",
        help="Record failed oracle attempt and evaluate 2-strike breaker",
    )
    parser.add_argument("--reason", default="Oracle verification failed")
    parser.add_argument(
        "--rollback-and-brief",
        metavar="ID",
        help="Rollback working tree to checkpoint and output clean-context brief",
    )
    parser.add_argument("--snapshot", action="store_true", help="PreCompact snapshot summary")
    parser.add_argument("--status", action="store_true", help="Print current milestone summary")
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    rk_dir = ws / ".rk"
    rk_dir.mkdir(parents=True, exist_ok=True)

    try:
        return _dispatch(args, ws, rk_dir, parser)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 1


def _dispatch(
    args: argparse.Namespace,
    ws: Path,
    rk_dir: Path,
    parser: argparse.ArgumentParser,
) -> int:
    if args.batch_init:
        rc, head = run_git(ws, "rev-parse", "--short", "HEAD")
        rc_full, head_full = run_git(ws, "rev-parse", "HEAD")
        features: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in [s.strip() for s in args.milestones.split("|") if s.strip()]:
            parts = raw.split(":", 2)
            if len(parts) != 3:
                print(
                    json.dumps(
                        {"error": f"Invalid milestone spec '{raw}'; expected ID:domain:criteria"}
                    )
                )
                return 1
            mid, domain, criteria = (p.strip() for p in parts)
            if not MILESTONE_ID_RE.fullmatch(mid):
                print(json.dumps({"error": f"Invalid milestone id '{mid}'."}))
                return 1
            if mid in seen:
                print(json.dumps({"error": f"Duplicate milestone id '{mid}'."}))
                return 1
            seen.add(mid)
            is_first = len(features) == 0
            features.append(
                {
                    "id": mid,
                    "domain": domain,
                    "acceptance_criteria": criteria,
                    "status": "in_progress" if is_first else "pending",
                    "passes": False,
                    "failed_attempts": 0,
                    "negative_constraints": [],
                    "checkpoint_commit": (head_full if rc_full == 0 else None)
                    if is_first
                    else None,
                    "baseline_untracked": _list_untracked(ws) if is_first else [],
                }
            )
        doc = {
            "schema_version": "1.0.0",
            "goal": args.batch_init,
            "created_at_utc": utc_now(),
            "baseline_commit": head if rc == 0 else None,
            "features": features,
        }
        save_features(rk_dir, doc)
        log_progress(
            rk_dir,
            f"BATCH_INIT goal='{args.batch_init}' count={len(features)} baseline={doc['baseline_commit']}",
        )
        print(
            json.dumps(
                {
                    "status": "batch_initialized",
                    "baseline_commit": doc["baseline_commit"],
                    "milestones": [f["id"] for f in features],
                    "started": features[0]["id"] if features else None,
                }
            )
        )
        return 0

    if args.init:
        rc, head = run_git(ws, "rev-parse", "--short", "HEAD")
        doc = {
            "schema_version": "1.0.0",
            "goal": args.init,
            "created_at_utc": utc_now(),
            "baseline_commit": head if rc == 0 else None,
            "features": [],
        }
        save_features(rk_dir, doc)
        log_progress(rk_dir, f"INIT goal='{args.init}' baseline={doc['baseline_commit']}")
        print(
            json.dumps(
                {"status": "initialized", "baseline_commit": doc["baseline_commit"]}
            )
        )
        return 0

    if args.add_milestone:
        mid, domain, criteria = args.add_milestone
        if not MILESTONE_ID_RE.fullmatch(mid):
            print(json.dumps({"error": f"Invalid milestone id '{mid}'."}))
            return 1
        doc = load_features(rk_dir)
        if _find_feature(doc, mid) is not None:
            print(json.dumps({"error": f"Duplicate milestone id '{mid}'."}))
            return 1
        doc["features"].append(
            {
                "id": mid,
                "domain": domain,
                "acceptance_criteria": criteria,
                "status": "pending",
                "passes": False,
                "failed_attempts": 0,
                "negative_constraints": [],
                "checkpoint_commit": None,
            }
        )
        save_features(rk_dir, doc)
        log_progress(rk_dir, f"ADD milestone={mid} domain={domain}")
        print(json.dumps({"status": "added", "id": mid}))
        return 0

    if args.start:
        doc = load_features(rk_dir)
        feat = _find_feature(doc, args.start)
        if feat is None:
            print(json.dumps({"error": f"Unknown milestone id '{args.start}'."}))
            return 1
        rc, head = run_git(ws, "rev-parse", "HEAD")
        feat["status"] = "in_progress"
        feat["checkpoint_commit"] = head if rc == 0 else None
        feat["baseline_untracked"] = _list_untracked(ws)
        save_features(rk_dir, doc)
        log_progress(
            rk_dir, f"START milestone={args.start} checkpoint={head if rc == 0 else 'none'}"
        )
        print(
            json.dumps(
                {
                    "status": "in_progress",
                    "id": args.start,
                    "checkpoint": head if rc == 0 else None,
                }
            )
        )
        return 0

    if args.mark_pass:
        err_lv = _check_last_verify_not_failed(ws, rk_dir)
        if err_lv:
            print(json.dumps({"error": err_lv}))
            return 1
        doc = load_features(rk_dir)
        feat = _find_feature(doc, args.mark_pass)
        if feat is None:
            print(json.dumps({"error": f"Unknown milestone id '{args.mark_pass}'."}))
            return 1
        feat["passes"] = True
        feat["status"] = "completed"
        save_features(rk_dir, doc)
        log_progress(rk_dir, f"PASS milestone={args.mark_pass}")
        print(json.dumps({"status": "completed", "id": args.mark_pass, "passes": True}))
        return 0

    if args.batch_pass:
        err_lv = _check_last_verify_not_failed(ws, rk_dir)
        if err_lv:
            print(json.dumps({"error": err_lv}))
            return 1
        doc = load_features(rk_dir)
        ids = [i.strip() for i in args.batch_pass.split(",") if i.strip()]
        for mid in ids:
            feat = _find_feature(doc, mid)
            if feat is None:
                print(json.dumps({"error": f"Unknown milestone id '{mid}'."}))
                return 1
            feat["passes"] = True
            feat["status"] = "completed"
        save_features(rk_dir, doc)
        log_progress(rk_dir, f"BATCH_PASS milestones={','.join(ids)}")
        print(json.dumps({"status": "completed", "ids": ids, "passes": True}))
        return 0

    if args.record_failure:
        doc = load_features(rk_dir)
        feat = _find_feature(doc, args.record_failure)
        if feat is None:
            print(
                json.dumps({"error": f"Unknown milestone id '{args.record_failure}'."})
            )
            return 1
        strikes = int(feat.get("failed_attempts", 0)) + 1
        feat["failed_attempts"] = strikes
        feat.setdefault("negative_constraints", []).append(args.reason[:300])
        tripped = strikes >= 2
        if strikes >= 3:
            action = "HALT_AND_ESCALATE_HUMAN"
            exit_code = 3
        elif strikes == 2:
            action = "RUN_ROLLBACK_AND_FRESH_CONTEXT"
            exit_code = 2
        else:
            action = "SINGLE_TARGETED_FIX"
            exit_code = 0
        save_features(rk_dir, doc)
        log_progress(
            rk_dir,
            f"FAIL milestone={args.record_failure} strikes={strikes} action={action} reason={args.reason[:120]}",
        )
        print(
            json.dumps(
                {
                    "id": args.record_failure,
                    "failed_attempts": strikes,
                    "circuit_breaker_tripped": tripped,
                    "action": action,
                }
            )
        )
        return exit_code

    if args.rollback_and_brief:
        feat_path = rk_dir / "feature_list.json"
        if feat_path.is_file():
            doc = load_features(rk_dir)
        else:
            rc_s, head_s = run_git(ws, "rev-parse", "--short", "HEAD")
            doc = {
                "schema_version": "1.0.0",
                "goal": f"Ad-hoc rollback: {args.rollback_and_brief}",
                "created_at_utc": utc_now(),
                "baseline_commit": head_s if rc_s == 0 else None,
                "features": [],
            }
        feat = _find_feature(doc, args.rollback_and_brief)
        if feat is None:
            if not MILESTONE_ID_RE.fullmatch(args.rollback_and_brief):
                print(
                    json.dumps(
                        {"error": f"Invalid milestone id '{args.rollback_and_brief}'."}
                    )
                )
                return 1
            rc_f, head_full = run_git(ws, "rev-parse", "HEAD")
            feat = {
                "id": args.rollback_and_brief,
                "domain": "code",
                "acceptance_criteria": "Recover cleanly from failed attempt and verify before finishing",
                "status": "in_progress",
                "passes": False,
                "failed_attempts": 1,
                "negative_constraints": [],
                "checkpoint_commit": head_full if rc_f == 0 else None,
                "baseline_untracked": [],
            }
            doc.setdefault("features", []).append(feat)
            save_features(rk_dir, doc)
        ckpt = feat.get("checkpoint_commit")
        rb_info = "no_git_checkpoint"
        if ckpt:
            gi_path = ws / ".gitignore"
            gi_marker = "# Transient reliability-kernel"
            gi_rk_tail: str | None = None
            if gi_path.is_file():
                gi_txt = gi_path.read_text(encoding="utf-8", errors="replace")
                if gi_marker in gi_txt:
                    gi_rk_tail = gi_txt[gi_txt.index(gi_marker) :]
            rc_reset, out_reset = run_git(ws, "reset", "HEAD", "--", ".")
            rc_co, out_co = run_git(ws, "checkout", "--", ".")
            if gi_rk_tail:
                cur_gi = (
                    gi_path.read_text(encoding="utf-8", errors="replace")
                    if gi_path.is_file()
                    else ""
                )
                if gi_marker not in cur_gi:
                    sep = "\n\n" if cur_gi.strip() else ""
                    _atomic_write_text(gi_path, cur_gi.rstrip() + sep + gi_rk_tail)
            baseline_untracked = set(feat.get("baseline_untracked", []))
            removed: list[str] = []
            for rel in _list_untracked(ws):
                if rel not in baseline_untracked:
                    fp = ws / rel
                    try:
                        if fp.is_file() or fp.is_symlink():
                            fp.unlink(missing_ok=True)
                            removed.append(rel)
                    except OSError:
                        pass
            rb_info = (
                f"git_reset_rc={rc_reset}; git_checkout_rc={rc_co}; "
                f"removed_untracked={len(removed)}: "
                f"{(out_reset + ' ' + out_co).strip()}"
            )
        brief = {
            "handoff_mode": "FRESH_CONTEXT_RESET",
            "milestone_id": feat["id"],
            "domain": feat["domain"],
            "acceptance_criteria": feat["acceptance_criteria"],
            "rollback_result": rb_info,
            "negative_constraints_do_not_repeat": feat.get("negative_constraints", []),
        }
        _atomic_write_text(
            rk_dir / f"handoff_{feat['id']}.json",
            json.dumps(brief, indent=2, ensure_ascii=False) + "\n",
        )
        constraints = [str(c) for c in (feat.get("negative_constraints") or []) if c]
        if constraints:
            lp = rk_dir / "lessons.json"
            try:
                ldoc = json.loads(lp.read_text(encoding="utf-8")) if lp.is_file() else {}
                if not isinstance(ldoc, dict):
                    ldoc = {}
            except Exception:
                ldoc = {}
            l_items = [x for x in (ldoc.get("lessons") or []) if isinstance(x, dict)]
            last_c = re.sub(
                r"(?:[A-Za-z]:[/\\][^\s\"']+|/(?:Users|home)/[^\s\"']+)",
                "<path>",
                " ".join(constraints[-1].split()),
            )[:160].strip()
            dom_s = str(feat.get("domain") or "code")
            sig = f"{dom_s}:{last_c.lower()[:60]}"
            if last_c and not any(it.get("sig") == sig for it in l_items):
                l_items.insert(
                    0,
                    {
                        "sig": sig,
                        "domain": dom_s,
                        "lesson": f"Avoid repeating: {last_c}"[:160],
                        "hits": 1,
                        "updated_at_utc": utc_now(),
                    },
                )
                _atomic_write_text(
                    lp,
                    json.dumps(
                        {"schema_version": "1.0.0", "lessons": l_items[:12]},
                        indent=2,
                        ensure_ascii=False,
                    )
                    + "\n",
                )
        log_progress(rk_dir, f"CIRCUIT_BREAKER_RESET milestone={feat['id']} {rb_info}")
        print(json.dumps(brief, indent=2, ensure_ascii=False))
        return 0

    if args.snapshot:
        log_progress(rk_dir, "PRE_COMPACT_SNAPSHOT saved")
        print(json.dumps({"status": "snapshot_recorded"}))
        return 0

    if args.status:
        doc = load_features(rk_dir)
        print(json.dumps(doc, indent=2, ensure_ascii=False))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
