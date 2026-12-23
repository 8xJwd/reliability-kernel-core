#!/usr/bin/env python3
"""
rk_router.py — Lean Pre-Routing & Anti-Hallucination Dispatch (v1.0.0).
Classifies queries into FAST_PATH / SLOW_PATH / SLOW_PATH_FAIL_CLOSED across
3 real domains (code, ui, critical), delegates repo_map to rk_context.py, and
surfaces quarantined Closed-World items without legacy media/vision/creative bloat.
"""
from __future__ import annotations

import argparse
import importlib
import io
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent

DOMAIN_KEYWORDS: dict[str, set[str]] = {
    "code": {
        "api", "ast", "async", "backend", "bug", "class", "cli", "code", "commit",
        "compile", "config", "def", "dependency", "docker", "endpoint", "error",
        "fix", "function", "git", "import", "lint", "method", "module", "mypy",
        "node", "package", "parse", "parser", "pytest", "python", "refactor",
        "regex", "repo", "ruff", "rust", "script", "server", "sql", "sqlite",
        "stub", "syntax", "test", "tests", "typescript", "unittest",
    },
    "ui": {
        "3d", "animation", "button", "bouton", "canvas", "castle", "chateau",
        "css", "dashboard", "dom", "figma", "form", "frontend", "html",
        "interface", "layout", "mesh", "modal", "orbit", "page", "responsive",
        "scene", "shader", "svg", "tailwind", "three", "ui", "ux", "viewport",
        "voxel", "web", "webgl", "webpage", "widget",
    },
    "critical": {
        "auth", "credentials", "delete", "deploy", "deployment", "deploiement",
        "destroy", "drop", "encrypt", "env", "exploit", "force", "firewall",
        "iam", "injection", "key", "migrate", "migration", "oauth", "password",
        "payment", "permission", "prod", "production", "rm", "secret", "secrets",
        "security", "supprime", "supprimer", "token", "vulnerability",
    },
}

_CRITICAL_DESTRUCTIVE_VERBS = {
    "drop", "delete", "destroy", "wipe", "purge", "deploy", "deploiement",
    "supprime", "supprimer", "efface", "effacer", "migrate", "migration",
}

_CRITICAL_TARGETS = {
    "prod", "production", "database", "db", "sql", "table", "tables", "secret",
    "secrets", "env", "auth", "iam", "key", "keys", "token", "tokens",
    "credentials", "payment",
}

_FAST_INTENT_CUES = {
    "analyse", "analyser", "analyze", "avis", "bilan", "combien", "comment",
    "compare", "comparer", "comprendre", "comprends", "cost", "cout", "coût",
    "decrire", "decris", "define", "definis", "describe", "detail", "details",
    "equilibre", "équilibre", "explain", "explique", "expliquer", "feedback",
    "haiku", "histoire", "how", "montre", "montrer", "opinion", "overview",
    "poem", "poeme", "pourquoi", "question", "questions", "rentable",
    "rentabilite", "rentabilité", "resume", "resumer", "review", "roi",
    "story", "summarize", "traduis", "translate", "verdict", "what", "why",
}

_ACTION_CUES = {
    "add", "ajoute", "build", "cree", "create", "corrige", "corri", "corriger",
    "debug", "delete", "deploy", "develop", "developpe", "edit", "faire", "fix",
    "implement", "implemente", "refactor", "remove", "run", "test", "update",
    "verify", "write", "ecris",
}

_APP_BUILD_CUES = {"app", "application", "platform", "plateforme", "saas", "software", "logiciel", "site"}

_RIGOROUS_CUES = {
    "all", "across", "architecture", "audit", "entire", "full", "migrate",
    "migration", "multi-file", "overhaul", "production", "refactor", "rewrite",
    "security", "system",
}

_GENERIC_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "help",
    "check", "tool", "file", "files", "les", "des", "une", "pour", "avec",
    "dans", "sur", "est", "que", "qui",
}

UI_RUBRIC: list[str] = [
    "Use concise helpers (~380-480 lines); draw back-to-front without obscuring focal light/water; multiply albedo by (ambient+diffuse) so materials never clip white; for 3D WebGL use a single shader program + CSS sky gradient (alpha:true) + separate scene/water meshes, per-vertex aCol, and bounding-box auto-framing (>=14% margin); for 2D use bezier curves with devicePixelRatio.",
    "Ensure readable WCAG contrast, 0px horizontal overflow across desktop & mobile, unique DOM IDs, and working interactive controls.",
    "Verify with rk_verify.py --domain ui --runtime --capture .rk/visual --brief (add --strict-ui for layout/framing gates); inspect captured PNG or scene_map and patch minimally on failure.",
]

QUALITY_RUBRICS: dict[str, list[str]] = {
    "code": [
        "Slice first via rk_context.py --map/--slice (avoid whole-file reads).",
        "Ground all imports, symbols & kwargs via rk_ground.py --check-code --diff.",
        "Run rk_verify.py --domain code --brief before any completion claim.",
    ],
    "ui": UI_RUBRIC,
    "critical": [
        "Refuse unverified mutations; block secrets, .env, SSRF and history-destroying commands.",
        "Run rk_verify.py --domain critical --brief and require human signoff on destructive diffs.",
    ],
}


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _load_sibling(mod_name: str) -> Any | None:
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    try:
        return importlib.import_module(mod_name)
    except Exception:
        return None


def _tokenize(text: str) -> list[str]:
    cleaned = (
        text.lower()
        .replace("é", "e")
        .replace("è", "e")
        .replace("ê", "e")
        .replace("à", "a")
        .replace("î", "i")
        .replace("ï", "i")
    )
    return re.findall(r"[a-z0-9_.-]+", cleaned)


def classify(query: str) -> tuple[str, str, str]:
    """Return (domain, mode, reason) across code | ui | critical."""
    tokens = _tokenize(query)
    tok_set = set(tokens)
    has_code_ident = bool(
        re.search(
            r"`[^`]+`|\.(?:py|js|ts|tsx|html|css|json|sql)\b|[A-Za-z_][A-Za-z0-9_]*\([^)]*\)|\b[a-z]+_[a-z0-9_]+\b",
            query,
        )
    )

    # Critical safety gate takes precedence whenever destructive action + sensitive target meet
    has_crit_verb = bool(tok_set & _CRITICAL_DESTRUCTIVE_VERBS)
    has_crit_target = bool(tok_set & _CRITICAL_TARGETS)
    ui_only_delete = ("delete" in tok_set or "supprimer" in tok_set) and bool(
        tok_set & {"button", "bouton", "css", "icon", "card"}
    ) and not has_crit_target
    if (has_crit_verb and has_crit_target) and not ui_only_delete:
        return "critical", "SLOW_PATH_FAIL_CLOSED", "destructive_or_sensitive_target"
    if len(tok_set & DOMAIN_KEYWORDS["critical"]) >= 2 and not ui_only_delete:
        return "critical", "SLOW_PATH_FAIL_CLOSED", "critical_keyword_pair"

    scores: dict[str, int] = {
        "code": len(tok_set & DOMAIN_KEYWORDS["code"]) + (2 if has_code_ident else 0),
        "ui": len(tok_set & DOMAIN_KEYWORDS["ui"]),
        "critical": 0 if ui_only_delete else len(tok_set & DOMAIN_KEYWORDS["critical"]),
    }

    is_pure_creative_or_qa = bool(tok_set & _FAST_INTENT_CUES) and not has_code_ident
    has_build_or_fix = bool(tok_set & (_ACTION_CUES - {"ecris", "write", "explain", "explique"}))
    if is_pure_creative_or_qa and not has_build_or_fix:
        best_dom = "code" if scores["code"] >= scores["ui"] else "ui"
        return best_dom, "FAST_PATH", "direct_qa_or_creative"

    is_app_request = bool(tok_set & _APP_BUILD_CUES) and bool(tok_set & _ACTION_CUES)
    domain = "ui" if scores["ui"] > scores["code"] else "code"
    if (
        scores["ui"] == 0
        and scores["code"] == 0
        and not has_code_ident
        and not is_app_request
        and len(tokens) <= 12
    ):
        return "code", "FAST_PATH", "short_general_query"
    return domain, "SLOW_PATH", f"matched_{domain}"


def _compute_domains(query: str, primary: str) -> list[str]:
    tok_set = set(_tokenize(query))
    out = [primary]
    for dom in ("code", "ui"):
        if dom != primary and (tok_set & DOMAIN_KEYWORDS[dom]):
            out.append(dom)
    return out


def _detect_python_cmd(manifest: dict[str, Any]) -> str:
    oracles = manifest.get("domain_oracles", {})
    if isinstance(oracles, dict) and isinstance(oracles.get("python_cmd"), list) and oracles["python_cmd"]:
        return " ".join(str(x) for x in oracles["python_cmd"])
    return "python"


def _extract_quarantined_items(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for sk in manifest.get("skills", []) or []:
        if isinstance(sk, dict) and sk.get("security_status") == "QUARANTINED":
            items.append(
                {
                    "type": "skill",
                    "id": str(sk.get("id") or "unknown"),
                    "issues": list(sk.get("security_issues") or [])[:2],
                }
            )
    for srv in manifest.get("mcp_servers", []) or []:
        if not isinstance(srv, dict):
            continue
        for t in srv.get("tools", []) or []:
            if isinstance(t, dict) and t.get("security_status") == "QUARANTINED":
                items.append(
                    {
                        "type": "mcp_tool",
                        "id": str(t.get("canonical_id") or t.get("name") or "unknown"),
                        "issues": list(t.get("security_issues") or [])[:2],
                    }
                )
    return items


def _load_relevant_lessons(workspace: Path | None, domain: str) -> list[str]:
    if workspace is None:
        return []
    lp = workspace / ".rk" / "lessons.json"
    if not lp.is_file():
        return []
    try:
        doc = json.loads(lp.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return []
    if not isinstance(doc, dict):
        return []
    out: list[str] = []
    for row in doc.get("lessons", []) or []:
        if isinstance(row, dict) and row.get("lesson"):
            if row.get("domain") == domain or not out:
                out.append(str(row["lesson"]))
        if len(out) >= 3:
            break
    return out


def _select_tools_and_toolbox(
    query: str, domain: str, manifest: dict[str, Any]
) -> tuple[list[str], list[str], list[dict[str, str]]]:
    q_terms = {t for t in _tokenize(query) if len(t) >= 3 and t not in _GENERIC_STOPWORDS}
    toolbox: list[dict[str, str]] = []
    scored_skills: list[tuple[int, str]] = []
    scored_mcp: list[tuple[int, str]] = []

    for sk in manifest.get("skills", []) or []:
        if not isinstance(sk, dict) or sk.get("security_status") != "TRUSTED":
            continue
        sid = str(sk.get("id") or "")
        if not sid or sid == "reliability-kernel":
            continue
        desc = str(sk.get("description") or "")
        toolbox.append({"kind": "skill", "id": sid, "description": desc[:90]})
        text_toks = set(_tokenize(f"{sid} {desc}"))
        overlap = len(q_terms & text_toks) + (1 if domain in text_toks else 0)
        if overlap > 0:
            scored_skills.append((overlap, sid))

    for srv in manifest.get("mcp_servers", []) or []:
        if not isinstance(srv, dict):
            continue
        for t in srv.get("tools", []) or []:
            if not isinstance(t, dict) or t.get("security_status") != "TRUSTED":
                continue
            cid = str(t.get("canonical_id") or t.get("name") or "")
            desc = str(t.get("description") or "")
            if not cid:
                continue
            toolbox.append({"kind": "mcp", "id": cid, "description": desc[:90]})
            text_toks = set(_tokenize(f"{cid} {desc}"))
            overlap = len(q_terms & text_toks)
            if overlap > 0:
                scored_mcp.append((overlap, cid))

    scored_skills.sort(key=lambda x: (-x[0], x[1]))
    scored_mcp.sort(key=lambda x: (-x[0], x[1]))
    return (
        [x[1] for x in scored_skills[:2]],
        [x[1] for x in scored_mcp[:3]],
        toolbox,
    )


def _delegated_repo_map(workspace: Path | None, query: str, budget: int = 700) -> list[dict[str, Any]]:
    if workspace is None or not workspace.is_dir():
        return []
    rk_ctx = _load_sibling("rk_context")
    if rk_ctx is None or not hasattr(rk_ctx, "repo_map"):
        return []
    res = rk_ctx.repo_map(workspace, query=query, budget_tokens=budget, max_files=12)
    out: list[dict[str, Any]] = []
    for f in res.get("files", []) or []:
        if not isinstance(f, dict):
            continue
        syms = [
            str(s.get("qualname") or s.get("name"))
            for s in f.get("symbols", []) or []
            if isinstance(s, dict)
        ]
        out.append({"path": f.get("path"), "lines": f.get("lines", 0), "symbols": syms[:8]})
    return out


def _assess_scope_discernment(query: str) -> dict[str, Any] | None:
    toks = set(_tokenize(query))
    has_app = bool(toks & _APP_BUILD_CUES)
    has_build = bool(toks & _ACTION_CUES)
    has_concrete = bool(
        re.search(r"\.(?:py|js|ts|tsx|html|sql)\b", query)
        or (toks & {"react", "fastapi", "flask", "django", "nextjs", "sqlite", "postgres", "tailwind"})
    )
    if has_app and has_build and not has_concrete:
        return {
            "clarity": "NEEDS_CLARIFICATION",
            "clarification_questions": [
                "Target platform & stack? (Web app, mobile, or CLI)",
                "Core user workflow & primary data entities?",
                "Persistence & authentication requirements?",
                "Visual layout & success acceptance criteria?",
            ],
            "blueprint_checklist": [
                "scope", "stack", "data_model", "routes", "ui_flow", "security", "tests"
            ],
        }
    return None


def route(
    query: str,
    manifest: dict[str, Any] | None = None,
    workspace: Path | None = None,
    budget: int = 700,
) -> dict[str, Any]:
    mf = manifest or {}
    domain, mode, reason = classify(query)
    quarantined = _extract_quarantined_items(mf)

    if mode == "FAST_PATH":
        return {
            "domain": domain,
            "domains": [domain],
            "mode": "FAST_PATH",
            "tier": "TIER_0_DIRECT",
            "cognitive_mode": "DIRECT_PROSE",
            "reason": reason,
            "state_required": False,
            "evaluator_policy": "skip",
            "quality_rubric": [],
            "selected_skills": [],
            "selected_mcp_lazy": [],
            "quarantined_items": quarantined,
            "quarantined_alert": bool(quarantined),
            "directive": "Direct response allowed (0 kernel overhead).",
        }

    tok_set = set(_tokenize(query))
    scope_disc = _assess_scope_discernment(query)
    is_rigorous = (
        mode == "SLOW_PATH_FAIL_CLOSED"
        or bool(tok_set & _RIGOROUS_CUES)
        or scope_disc is not None
        or len(tok_set) >= 18
    )
    tier = "TIER_2_RIGOROUS" if is_rigorous else "TIER_1_LEAN"
    domains = _compute_domains(query, domain)
    py_cmd = _detect_python_cmd(mf)
    selected_skills, selected_mcp, toolbox = _select_tools_and_toolbox(query, domain, mf)
    lessons = _load_relevant_lessons(workspace, domain)
    rmap = _delegated_repo_map(workspace, query, budget=budget)

    scripts_rel = ".agents/skills/reliability-kernel/scripts"
    oracle = (
        f"{py_cmd} {scripts_rel}/rk_verify.py --domain ui --runtime --brief"
        if domain == "ui"
        else f"{py_cmd} {scripts_rel}/rk_verify.py --domain {domain} --brief"
    )
    recommended_commands = [
        f"{py_cmd} {scripts_rel}/rk_context.py --map --query \"{query[:50]}\" --budget {budget} --brief",
        f"{py_cmd} {scripts_rel}/rk_ground.py --check-code --diff --brief",
        oracle,
    ]
    decision: dict[str, Any] = {
        "domain": domain,
        "domains": domains,
        "mode": mode,
        "tier": tier,
        "cognitive_mode": "ANALYTICAL_RIGOROUS",
        "reason": reason,
        "state_required": tier == "TIER_2_RIGOROUS",
        "evaluator_policy": "required" if tier == "TIER_2_RIGOROUS" else "skip_if_oracle_green_first_try",
        "quality_rubric": QUALITY_RUBRICS.get(domain, QUALITY_RUBRICS["code"]),
        "oracle": oracle,
        "recommended_commands": recommended_commands,
        "selected_skills": selected_skills,
        "selected_mcp_lazy": selected_mcp,
        "quarantined_items": quarantined,
        "quarantined_alert": bool(quarantined),
        "verified_lessons": lessons,
        "repo_map": rmap,
        "kernel_dialog": {"posture": "ANALYTICAL_RIGOROUS", "cost_first": True},
    }
    if toolbox:
        decision["toolbox"] = toolbox
        decision["toolbox_rule"] = (
            "Suggested tools match query keywords; they are not the only ones available in toolbox."
        )
    if domain == "ui" and (tok_set & {"3d", "webgl", "shader", "mesh"}):
        decision["reference_hint"] = ".agents/skills/reliability-kernel/references/webgl-mini.md"
    if scope_disc is not None:
        decision["scope_discernment"] = scope_disc
    return decision


def _compact_cli_view(query: str, decision: dict[str, Any]) -> dict[str, Any]:
    _ = query
    if decision.get("mode") == "FAST_PATH":
        return {
            "domain": decision.get("domain", "code"),
            "mode": "FAST_PATH",
            "tier": "TIER_0_DIRECT",
            "quarantined_items": decision.get("quarantined_items", []),
            "directive": decision.get("directive", ""),
        }
    out: dict[str, Any] = {
        "domain": decision.get("domain", "code"),
        "domains": decision.get("domains", ["code"]),
        "mode": decision.get("mode", "SLOW_PATH"),
        "tier": decision.get("tier", "TIER_1_LEAN"),
        "state_required": bool(decision.get("state_required")),
        "evaluator_policy": decision.get("evaluator_policy", "skip_if_oracle_green_first_try"),
        "quality_rubric": list(decision.get("quality_rubric", []))[:4],
        "cli_rule": "Slice via rk_context.py; ground via rk_ground.py; never read rk_*.py/SKILL.md.",
        "oracle": decision.get("oracle"),
        "quarantined_items": decision.get("quarantined_items", []),
    }
    if decision.get("quarantined_alert"):
        out["quarantined_alert"] = True
    for k in ("selected_skills", "selected_mcp_lazy", "verified_lessons", "scope_discernment", "toolbox", "toolbox_rule", "reference_hint"):
        if decision.get(k):
            out[k] = decision[k]
    if decision.get("repo_map"):
        out["repo_map"] = [
            {"path": e.get("path"), "symbols": (e.get("symbols") or [])[:3]}
            for e in decision["repo_map"][:5]
            if isinstance(e, dict)
        ]
    return out


def _maybe_preflight(ws: Path, scope: str) -> dict[str, Any]:
    manifest_p = ws / ".rk" / "capabilities.manifest.json"
    discover_p = SCRIPT_DIR / "rk_discover.py"
    stale = True
    if manifest_p.is_file():
        age = time.time() - manifest_p.stat().st_mtime
        stale = age > 600.0
        # Also refresh immediately if any new skill appeared after manifest write
        skills_dir = ws / ".agents" / "skills"
        if not stale and skills_dir.is_dir():
            m_mtime = manifest_p.stat().st_mtime
            for sf in skills_dir.rglob("SKILL.md"):
                if sf.stat().st_mtime > m_mtime:
                    stale = True
                    break
    if (stale or not manifest_p.is_file()) and discover_p.is_file():
        subprocess.run(
            [
                sys.executable,
                str(discover_p),
                "--mode",
                "bootstrap",
                "--scope",
                scope,
                "--workspace",
                str(ws),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    if manifest_p.is_file():
        try:
            doc = json.loads(manifest_p.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return doc
        except (ValueError, OSError):
            pass
    return {}


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description="reliability-kernel lean router v1.0.0")
    parser.add_argument("--query", default="")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--scope", default="workspace", choices=("workspace", "global", "all"))
    parser.add_argument("--budget", type=int, default=700)
    parser.add_argument("--brief", action="store_true")
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    manifest: dict[str, Any] = {}
    if args.preflight:
        manifest = _maybe_preflight(ws, args.scope)
    elif args.manifest and Path(args.manifest).is_file():
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    else:
        mp = ws / ".rk" / "capabilities.manifest.json"
        if mp.is_file():
            try:
                manifest = json.loads(mp.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                manifest = {}

    decision = route(args.query, manifest=manifest, workspace=ws, budget=max(120, args.budget))
    compact = _compact_cli_view(args.query, decision)
    if args.brief:
        print(
            f"{compact.get('mode')} domain={compact.get('domain')} tier={compact.get('tier')} "
            f"quarantined={len(compact.get('quarantined_items', []))} oracle={compact.get('oracle', '-')}"
        )
    else:
        print(json.dumps(compact, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
