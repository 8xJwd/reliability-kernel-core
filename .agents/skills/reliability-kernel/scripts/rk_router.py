#!/usr/bin/env python3
"""
rk_router.py — Adaptive 3-Tier Classifier, Cognitive Posture, Vision & Repo-Map Router (v0.1).
Classifies tasks into TIER_0_DIRECT / TIER_1_LEAN / TIER_2_RIGOROUS, adapts cognitive
posture (ANALYTICAL_RIGOROUS / CREATIVE_EXPLORATORY / HYBRID_PHASED), negotiates
model-aware Foveal Vision (web/image/video/desktop) with the AI, extracts a compact
repo-map, invalidates stale manifests on edits, and excludes all QUARANTINED items.
"""
from __future__ import annotations

import argparse
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def fold_accents(text: str) -> str:
    return "".join(
        ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch)
    )


DOMAIN_KEYWORDS: dict[str, set[str]] = {
    "critical": {
        "deploy",
        "production",
        "prod",
        "delete",
        "drop",
        "migrate",
        "migration",
        "rm",
        "force",
        "payment",
        "transfer",
        "secret",
        "credential",
        "iam",
        "firewall",
        "terraform",
        "supprime",
        "supprimer",
        "efface",
        "effacer",
        "deploie",
        "deploiement",
        "deployer",
        "ecrase",
        "ecraser",
        "irreversible",
        "paiement",
        "banque",
    },
    "video": {
        "video",
        "montage",
        "ffmpeg",
        "ffprobe",
        "otio",
        "opentimelineio",
        "timeline",
        "resolve",
        "davinci",
        "premiere",
        "remotion",
        "audio",
        "loudness",
        "ebur128",
        "sous-titres",
        "subtitles",
        "contact-sheet",
        "codec",
        "mp4",
        "mov",
        "fps",
        "motion",
        "storyboard",
        "cinematique",
        "cinematic",
        "trailer",
        "teaser",
        "reel",
        "showreel",
        "keynote",
        "sound",
        "soundtrack",
        "60fps",
        "30fps",
        "24fps",
        "transitions",
        "keyframe",
        "keyframes",
        "kinetic",
        "voiceover",
        "manim",
    },
    "game": {
        "game",
        "jeu",
        "godot",
        "unity",
        "unreal",
        "pygame",
        "hitbox",
        "collision",
        "shader",
        "sprite",
        "npc",
        "gameplay",
        "headless",
        "game_level",
        "tilemap",
    },
    "ui": {
        "ui",
        "html",
        "css",
        "frontend",
        "dashboard",
        "tableau",
        "interface",
        "landing",
        "affiche",
        "poster",
        "canvas",
        "svg",
        "widget",
        "composant",
        "component",
        "design",
        "maquette",
        "layout",
        "responsive",
        "boutons",
        "bouton",
        "branding",
        "identite",
        "palette",
        "typographie",
        "typographique",
        "typography",
        "visuel",
        "visuelle",
    },
    "code": {
        "code",
        "bug",
        "fix",
        "corriger",
        "refactor",
        "test",
        "pytest",
        "mypy",
        "ruff",
        "typescript",
        "python",
        "rust",
        "react",
        "api",
        "endpoint",
        "database",
        "sql",
        "build",
        "compile",
        "lint",
        "pr",
        "commit",
        "repo",
        "function",
        "class",
        "module",
        "skill",
        "hook",
        "debug",
        "web",
        "browser",
        "screenshot",
        "localhost",
        "console",
        "dom",
        "lighthouse",
        "devtools",
        "javascript",
        "js",
        "json",
        "yaml",
        "dockerfile",
    },
    "data": {
        "data",
        "donnees",
        "csv",
        "parquet",
        "pandas",
        "benchmark",
        "statistique",
        "analyse",
        "analyser",
        "dataset",
        "research",
        "recherche",
        "sources",
        "citation",
        "finance",
        "regression",
        "graph",
        "chart",
        "metrics",
        "kpi",
        "sqlite",
        "duckdb",
    },
    "writing": {
        "rapport",
        "strategie",
        "article",
        "contrat",
        "juridique",
        "legal",
        "proposition",
        "memo",
        "architecture",
        "specification",
        "spec",
        "cahier",
        "audit",
        "scenario",
        "screenplay",
        "pitch",
        "deck",
        "nouvelle",
        "roman",
        "chapitre",
        "manifeste",
        "manifesto",
        "narratif",
        "narrative",
        "storytelling",
        "editorial",
        "editoriale",
    },
    "creative_simple": {
        "poeme",
        "haiku",
        "histoire",
        "brainstorm",
        "idee",
        "blague",
        "resume",
        "traduis",
        "translate",
        "synonyme",
        "bonjour",
        "salut",
        "hello",
        "hi",
        "explique",
        "explain",
        "definition",
        "define",
        "email",
        "mail",
        "slogan",
        "story",
        "poem",
        "joke",
        "ecris",
        "raconte",
    },
}

INHERENT_CRITICAL_CUES = {
    "deploy",
    "deploie",
    "deployer",
    "deploiement",
    "migrate",
    "migration",
    "payment",
    "paiement",
    "banque",
    "secret",
    "credential",
    "iam",
    "firewall",
    "terraform",
    "irreversible",
    "drop",
    "supprime",
    "supprimer",
    "efface",
    "effacer",
    "ecrase",
    "ecraser",
}

CRITICAL_TARGET_NOUNS = {
    "sql",
    "table",
    "tables",
    "database",
    "db",
    "prod",
    "production",
    "main",
    "master",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "iam",
    "firewall",
    "terraform",
    "paiement",
    "payment",
    "banque",
    "bank",
    "serveur",
    "server",
    "disque",
    "disk",
    "deploy",
    "deploiement",
}

CRITICAL_AMBIGUOUS_CUES = {"force", "delete", "production", "prod", "rm", "transfer"}

CREATIVE_LITERARY_CUES = {
    "poeme",
    "poem",
    "haiku",
    "histoire",
    "story",
    "blague",
    "joke",
    "synonyme",
    "bonjour",
    "salut",
    "hello",
    "hi",
    "slogan",
    "brainstorm",
    "traduis",
    "translate",
    "resume",
}

APP_PRODUCT_CUES = {
    "application",
    "app",
    "appli",
    "plateforme",
    "platform",
    "saas",
    "logiciel",
    "software",
    "webapp",
    "site",
    "website",
    "portail",
    "portal",
    "mobile",
    "outil",
    "systeme",
    "system",
}

BUILD_INTENT_CUES = {
    "faire",
    "creer",
    "create",
    "construire",
    "build",
    "developper",
    "develop",
    "concevoir",
    "make",
    "lancer",
    "launch",
    "demarrer",
    "realiser",
    "monter",
}

CONCRETE_SPEC_CUES = {
    "pytest",
    "mypy",
    "ruff",
    "fastapi",
    "django",
    "flask",
    "nextjs",
    "react",
    "vue",
    "svelte",
    "flutter",
    "sqlite",
    "postgres",
    "postgresql",
    "mongodb",
    "docker",
    "kubernetes",
    "endpoint",
    "endpoints",
    "bug",
    "fix",
    "corrige",
    "corriger",
    "refactor",
    "test",
    "tests",
    "audit",
    "lint",
    "schema",
    "migration",
    "css",
    "html",
}

CREATIVE_CRAFT_CUES = {
    "design",
    "creatif",
    "creative",
    "pub",
    "publicite",
    "campagne",
    "affiche",
    "poster",
    "branding",
    "logo",
    "maquette",
    "identite",
    "visuel",
    "visuelle",
    "video",
    "montage",
    "storytelling",
    "esthetique",
    "artistic",
    "artistique",
    "animation",
    "ux",
    "landing",
    "jeu",
    "game",
    "slogan",
    "article",
    "rapport",
    "redige",
    "presentation",
    "motion",
    "storyboard",
    "cinematique",
    "cinematic",
    "trailer",
    "teaser",
    "showreel",
    "keynote",
    "typographie",
    "typographique",
    "typography",
    "editorial",
    "editoriale",
    "scenario",
    "pitch",
    "nouvelle",
    "roman",
    "narratif",
    "narrative",
    "dramatique",
    "sound",
    "transitions",
}

AMBITIOUS_CREATIVE_CUES = {
    "nouvelle",
    "roman",
    "chapitre",
    "scenario",
    "screenplay",
    "pitch",
    "deck",
    "manifesto",
    "manifeste",
    "editorial",
    "editoriale",
    "narration",
    "narratif",
    "narrative",
    "dramatique",
    "storytelling",
    "personnages",
    "worldbuilding",
    "identite",
    "typographique",
    "typographie",
    "branding",
    "galerie",
    "storyboard",
    "cinematique",
    "cinematic",
    "motion",
    "keynote",
    "showreel",
    "trailer",
    "teaser",
}

CREATIVE_SUBJECT_CUES = {
    "scenario",
    "screenplay",
    "storyboard",
    "pitch",
    "deck",
    "video",
    "trailer",
    "teaser",
    "affiche",
    "poster",
    "branding",
    "identite",
    "presentation",
    "showreel",
    "keynote",
    "clip",
    "film",
    "nouvelle",
    "roman",
}

ANALYTICAL_CUES = {
    "code",
    "bug",
    "fix",
    "corriger",
    "refactor",
    "api",
    "backend",
    "sql",
    "sqlite",
    "python",
    "typescript",
    "rust",
    "test",
    "pytest",
    "mypy",
    "algorithme",
    "algorithm",
    "physique",
    "calcul",
    "securite",
    "audit",
    "data",
    "csv",
    "benchmark",
    "architecture",
    "script",
    "hook",
    "database",
}

VISION_MEDIA_CUES = {
    "image",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "photo",
    "video",
    "mp4",
    "ecran",
    "screen",
    "desktop",
    "visuel",
    "visuelle",
    "ui",
    "dashboard",
    "affiche",
    "canvas",
    "screenshot",
    "capture",
    "fenetre",
    "window",
    "vision",
    "graph",
    "chart",
    "motion",
    "storyboard",
    "cinematique",
    "cinematic",
    "trailer",
    "teaser",
    "showreel",
    "keynote",
    "transitions",
    "60fps",
    "30fps",
    "poster",
}

USER_HOST_SCREEN_RX = re.compile(
    r"\b("
    r"mon\s+pc|mon\s+ecran|mon\s+ordinateur|mon\s+bureau|sur\s+mon\s+ecran|sur\s+mon\s+pc|"
    r"partage\s+d['’]?ecran|vois\s+mon\s+pc|regarde\s+mon\s+ecran|capture\s+mon\s+ecran|"
    r"my\s+pc|my\s+screen|my\s+desktop|my\s+computer|on\s+my\s+screen|check\s+my\s+screen|"
    r"see\s+my\s+screen|look\s+at\s+my\s+screen|look\s+at\s+my\s+desktop|"
    r"see\s+my\s+pc|share\s+my\s+screen|what(?:'s|\s+is)\s+on\s+my\s+screen"
    r")\b",
    re.IGNORECASE,
)

EXPLANATORY_CUES = {
    "explique",
    "explain",
    "definition",
    "define",
    "synonyme",
}

ACTION_CUES = {
    "fix",
    "corrige",
    "corriger",
    "refactor",
    "debug",
    "implement",
    "implementer",
    "build",
    "compile",
    "run",
    "verifier",
    "verifie",
    "verify",
    "execute",
    "executer",
    "test",
    "tester",
    "pytest",
    "deploy",
    "deploie",
    "deployer",
    "delete",
    "supprime",
    "supprimer",
    "efface",
    "effacer",
    "ecrase",
    "ecraser",
    "drop",
    "migrate",
    "migrer",
    "rm",
    "analyser",
    "analyze",
    "auditer",
    "audite",
    "audit",
    "cree",
    "creer",
    "create",
    "edit",
    "edite",
    "editer",
    "modifie",
    "modifier",
    "ajoute",
    "ajouter",
    "construis",
    "construire",
    "developpe",
    "developper",
    "genere",
    "generer",
    "lance",
    "lancer",
    "nettoie",
    "nettoyer",
    "optimise",
    "optimiser",
    "securise",
    "securiser",
    "ameliore",
    "ameliorer",
    "pousse",
    "pousser",
    "script",
    "ffmpeg",
    "ffprobe",
    "godot",
}

RIGOROUS_MULTI_CUES = {
    "milestones",
    "milestone",
    "jalons",
    "jalon",
    "migration",
    "refonte",
    "architecture",
    "overhaul",
    "end-to-end",
    "production",
}

CLI_DOMAIN_MAP: dict[str, list[str]] = {
    "code": ["git", "python", "python3", "pytest", "mypy", "ruff", "tsc", "cargo", "go", "rg", "jq"],
    "ui": ["node", "python", "python3", "git"],
    "game": ["godot", "unity", "python", "python3", "git"],
    "video": ["ffmpeg", "ffprobe", "python", "python3"],
    "data": ["python", "python3", "jq", "rg"],
    "critical": ["git", "docker", "snyk"],
    "writing": [],
    "creative_simple": [],
}

DOMAIN_PRIORITY = ("video", "game", "ui", "code", "data", "writing")

GENERIC_MCP_STOPWORDS = {
    "script",
    "file",
    "page",
    "list",
    "get",
    "set",
    "new",
    "run",
    "check",
    "start",
    "stop",
    "text",
    "data",
    "code",
    "tool",
    "test",
    "html",
    "video",
    "audio",
    "web",
    "pour",
    "avec",
    "une",
    "des",
    "les",
    "the",
    "and",
    "for",
}

QUALITY_RUBRICS: dict[str, list[str]] = {
    "code": [
        "Enumerate edge cases (empty/None/NaN/boundary inputs/UTF-8/injection) before coding.",
        "Write adversarial tests targeting real edge cases, never tautological smoke tests.",
        "Batch independent reads/edits; verify in 1 rk_verify.py --domain code run.",
        "Keep diff minimal and strictly typed; trigger 2-strike rollback on repeated fail.",
    ],
    "ui": [
        "Deliver cohesive high-contrast layout (balanced grid, zero overflow/overlaps, tabular numbers, clear legend).",
        "Use HiDPI devicePixelRatio canvas scaling + resize handler; prevent clipped charts/labels inside viewport.",
        "Wire EVERY interactive control to live JS handlers & valid DOM IDs; verify live reactivity with rk_vision.py.",
        "Verify once with rk_verify.py --domain ui (and --live when Playwright is available).",
    ],
    "video": [
        "Lock bespoke art direction (expressive typography, intentional palette, depth/lighting; zero static dark-card slideshow slop).",
        "Choreograph kinetic typography, spring-eased overlapping transitions & beat-synced sound design (-16..-14 LUFS).",
        "Run rk_verify.py --domain video (0 black/freeze/silence + creative_qc) & inspect 4x3 contact sheet via rk_vision.py.",
        "Perform keyframe aesthetic critique before final claim.",
    ],
    "game": [
        "Decouple physics/simulation state from frame rate & support deterministic reset.",
        "Test real input bindings, collisions, scoring, and game-over transitions.",
        "Ensure clear HUD telemetry, visual polish, and zero placeholder art.",
        "Verify headlessly with rk_verify.py --domain game before reporting completion.",
    ],
    "data": [
        "Enforce conservation laws, physical units, and numerical stability.",
        "Sanitize dirty rows (-9999/NA/NaN/duplicates/outliers/UTF-8) & weights explicitly.",
        "Verify via executable Python/SQL assertions; never extrapolate missing numbers.",
        "State units, uncertainties, and cleaning exclusions explicitly.",
    ],
    "writing": [
        "Lead with a sharp original angle, vivid voice & cadence; zero AI clichés ('delve', 'tapestry', filler).",
        "Ground narrative/arguments in concrete imagery, causal beats, or observed facts—no generic summaries.",
        "Verify Markdown integrity (zero placeholders/broken links/empty sections) via rk_verify.py --domain writing.",
        "Tighten draft 15-20% for punch, emotional resonance, and scannability.",
    ],
    "critical": [
        "Run mandatory --dry-run and inspect exact blast-radius diff first.",
        "Never touch secrets, credentials, force pushes, or destructive deletes.",
        "Isolate side effects and capture clean Git checkpoint before mutation.",
        "Halt for explicit human confirmation before irreversible execution.",
    ],
}


def tokenize(text: str) -> set[str]:
    raw_tokens = re.findall(r"[a-z0-9_-]{2,}", fold_accents(text).lower())
    out: set[str] = set(raw_tokens)
    for tok in raw_tokens:
        if "_" in tok or "-" in tok:
            for part in re.split(r"[_-]+", tok):
                if len(part) >= 2:
                    out.add(part)
    return out


def _detect_python_runner(manifest: dict[str, Any]) -> str:
    oracles = manifest.get("domain_oracles", {})
    if isinstance(oracles, dict):
        py_cmds = oracles.get("python_cmd", [])
        if isinstance(py_cmds, list) and py_cmds:
            return str(py_cmds[0])
    candidates = ("python", "python3") if os.name == "nt" else ("python3", "python")
    for cand in candidates:
        p = shutil.which(cand)
        if p and not (os.name == "nt" and "WindowsApps" in p):
            return cand
        if p and os.name == "nt":
            import subprocess

            try:
                proc = subprocess.run([p, "--version"], capture_output=True, timeout=2)
                if proc.returncode == 0:
                    return cand
            except Exception:
                continue
    return "python" if os.name == "nt" else "python3"


def _is_true_critical(tokens: set[str], scores: dict[str, int]) -> bool:
    if scores.get("critical", 0) == 0:
        return False
    has_inherent = bool(tokens & INHERENT_CRITICAL_CUES)
    non_ambig_targets = CRITICAL_TARGET_NOUNS - CRITICAL_AMBIGUOUS_CUES
    if has_inherent:
        return True
    # Ambiguous words ('delete', 'force', 'production', 'rm') require a sensitive target or multiple critical signals
    if (tokens & CRITICAL_AMBIGUOUS_CUES) and (
        bool(tokens & non_ambig_targets) or scores.get("critical", 0) >= 2
    ):
        return True
    return scores.get("critical", 0) >= 2


CODE_ARTIFACT_RX = re.compile(
    r"\b[\w./-]+\.(?:py|pyi|js|mjs|cjs|ts|tsx|jsx|go|rs|java|kt|c|h|cc|cpp|hpp|cs|rb|php|swift|sh|sql)\b"
    r"|\b[A-Za-z_]\w*\(|\b[a-z][a-z0-9]*_[a-z0-9_]+\b",
)

_EXPLICIT_APP_BUILD_RX = re.compile(
    r"\b(?:faire|creer|create|construire|build|developper|develop|coder|code|concevoir)"
    r"\s+(?:une?|an?|mon|ma|my|the|le|la)?\s*"
    r"(?:application|app|appli|webapp|saas|plateforme|platform|logiciel|site|website)\b"
)


def _is_app_product_build(tokens: set[str], folded: str) -> bool:
    if bool(tokens & CREATIVE_SUBJECT_CUES) and not _EXPLICIT_APP_BUILD_RX.search(folded):
        return False
    has_product = bool(tokens & APP_PRODUCT_CUES) or (
        bool(tokens & {"jeu", "game"})
        and bool(tokens & BUILD_INTENT_CUES)
        and not bool(
            tokens & {"poeme", "poem", "haiku", "blague", "joke", "explique", "explain"}
        )
    )
    if not has_product:
        return False
    return (
        bool(tokens & BUILD_INTENT_CUES)
        or bool(tokens & ACTION_CUES)
        or bool(
            re.search(
                r"\b(je veux|j'aimerais|on veut|i want|we want|need an?|let's|lets)\b",
                folded,
            )
        )
    )


def _assess_scope_discernment(
    query: str, domain: str, path_mode: str
) -> dict[str, Any] | None:
    if path_mode == "FAST_PATH" or domain == "critical":
        return None
    tokens = tokenize(query)
    folded = fold_accents(query).lower()
    if len(query) >= 260 or CODE_ARTIFACT_RX.search(query):
        return None
    if len(tokens & CONCRETE_SPEC_CUES) >= 2:
        return None
    if tokens & {
        "bug",
        "fix",
        "corrige",
        "corriger",
        "debug",
        "refactor",
        "audit",
        "lint",
        "erreur",
        "error",
        "crash",
    }:
        return None
    if not _is_app_product_build(tokens, folded):
        return None
    return {
        "clarity": "NEEDS_CLARIFICATION",
        "posture": "CLARIFY_AND_ARCHITECT",
        "reason": "Broad greenfield product request missing concrete stack, users, persistence, and MVP boundaries.",
        "clarification_questions": [
            "Target platform & stack? (Web app, mobile iOS/Android, desktop, or CLI)",
            "Users & accounts? (Single-user local/offline, multi-user auth, or public sharing)",
            "Core user flow & content? (Manual creation, AI-assisted, interactive branching, audio/media)",
            "Data persistence & export? (Local storage/SQLite, cloud DB, import/export)",
            "MVP v1 scope vs later phases? (Must-have features for a complete, stable first release)",
        ],
        "blueprint_checklist": [
            "1. Scope, Personas & End-to-End User Journeys (MVP vs v2)",
            "2. Architecture, Tech Stack & Module Boundaries",
            "3. Data Model, Persistence, Migrations & Backup/Export",
            "4. UI/UX Flows, Responsive Layout & Accessibility",
            "5. Edge Cases: Empty, Loading, Offline & Error States",
            "6. Security, Auth, Privacy & Input Validation",
            "7. Verification Plan: Unit, Integration, E2E & Visual QA",
        ],
        "directive": (
            "Ask clarifying questions first (or lock explicit assumptions if non-interactive), "
            "then draft a complete architectural plan covering every blueprint_checklist pillar before coding."
        ),
    }


_FICTION_STORY_RX = re.compile(
    r"\b(?:short\s+story|cyberpunk\s+story|sci-?fi\s+story|creative\s+writing|"
    r"write\s+a\s+(?:\d{3,4}[- ]word\s+)?(?:\w+\s+){0,2}story)\b"
)


def _is_creative_fiction_writing(
    tokens: set[str], folded: str, query: str
) -> bool:
    if CODE_ARTIFACT_RX.search(query) or _is_app_product_build(tokens, folded):
        return False
    if tokens & {
        "bug",
        "fix",
        "corriger",
        "refactor",
        "pytest",
        "mypy",
        "ruff",
        "compile",
        "deploy",
        "commit",
        "pr",
        "endpoint",
    }:
        return False
    return bool(tokens & {"nouvelle", "roman", "chapitre", "fiction", "screenplay", "scenario"}) or bool(
        _FICTION_STORY_RX.search(folded)
    )


def classify(query: str) -> tuple[str, str, str]:
    tokens = tokenize(query)
    folded = fold_accents(query).lower()
    scores = {dom: len(tokens & kws) for dom, kws in DOMAIN_KEYWORDS.items()}
    if CODE_ARTIFACT_RX.search(query) and not any(
        scores[d] for d in ("ui", "game", "data", "video")
    ):
        scores["code"] += 2

    has_action = bool(tokens & ACTION_CUES)
    has_literary = bool(tokens & CREATIVE_LITERARY_CUES)
    has_explain = bool(tokens & EXPLANATORY_CUES) or bool(
        re.search(r"\b(c'est quoi|qu'est-ce|what is|how does)\b", folded)
    )
    is_crit = _is_true_critical(tokens, scores)
    is_app_build = _is_app_product_build(tokens, folded)
    is_ambitious_creative = bool(tokens & AMBITIOUS_CREATIVE_CUES) or bool(
        re.search(r"\b\d{3,4}\s*(?:mots|words|frames|fps)\b", folded)
    )

    if is_crit and has_action:
        return "critical", "SLOW_PATH_FAIL_CLOSED", "high"

    if (
        (has_literary or has_explain)
        and not has_action
        and not is_crit
        and not is_app_build
        and not is_ambitious_creative
        and len(query) <= 220
    ):
        return "creative_simple", "FAST_PATH", "low"

    if is_crit:
        return "critical", "SLOW_PATH_FAIL_CLOSED", "high"

    if _is_creative_fiction_writing(tokens, folded, query):
        effort = (
            "high"
            if (len(query) > 120 or bool(re.search(r"\b\d{3,4}\b", folded)))
            else "medium"
        )
        return "writing", "SLOW_PATH", effort

    if is_app_build:
        scores["code"] = max(scores["code"], 2)
        scores["ui"] = max(scores["ui"], 1)

    best_dom: str | None = None
    best_score = 0
    for dom in DOMAIN_PRIORITY:
        if scores[dom] > best_score:
            best_score = scores[dom]
            best_dom = dom

    if best_dom is not None and best_score > 0:
        effort = (
            "high"
            if (is_app_build or len(query) > 180 or best_dom in ("video", "game"))
            else "medium"
        )
        return best_dom, "SLOW_PATH", effort

    if len(query) <= 220 or scores["creative_simple"] > 0:
        return "creative_simple", "FAST_PATH", "low"

    return "writing", "SLOW_PATH", "medium"


def _compute_domains(query: str, primary: str) -> list[str]:
    tokens = tokenize(query)
    folded = fold_accents(query).lower()
    if primary == "writing" and _is_creative_fiction_writing(tokens, folded, query):
        return ["writing"]
    scores = {dom: len(tokens & kws) for dom, kws in DOMAIN_KEYWORDS.items()}
    # Ambiguous standalone terms like 'physics' in scientific code shouldn't pull in 'game'
    explicit_game = bool(tokens & {"game", "jeu", "godot", "unity", "unreal", "pygame", "gameplay", "hitbox", "tilemap"})
    real_code_cues = DOMAIN_KEYWORDS["code"] - {"web", "browser", "screenshot", "dom", "console"}
    has_explicit_code = bool(tokens & real_code_cues) or bool(CODE_ARTIFACT_RX.search(query))
    ranked = [
        dom
        for _, _, dom in sorted(
            [
                (scores[d], -DOMAIN_PRIORITY.index(d), d)
                for d in DOMAIN_PRIORITY
                if scores[d] > 0
                and (d != "game" or explicit_game or scores[d] >= 2)
                and not (primary == "ui" and d == "code" and not has_explicit_code)
            ],
            reverse=True,
        )
    ]
    out: list[str] = [primary]
    for d in ranked:
        if d not in out and d != primary:
            out.append(d)
        if len(out) >= 3:
            break
    return out


def _compute_cognitive_posture(
    query: str, domains: list[str], agent_feedback: str | None
) -> tuple[str, list[str], list[dict[str, Any]]]:
    tokens = tokenize(query)
    folded = fold_accents(query).lower()
    fb = (agent_feedback or "").lower()
    has_creative = bool(tokens & CREATIVE_CRAFT_CUES) or any(
        d in ("ui", "video", "game", "writing") for d in domains
    )
    if domains == ["writing"] and _is_creative_fiction_writing(tokens, folded, query):
        has_logic = False
    else:
        has_logic = bool(tokens & ANALYTICAL_CUES) or any(
            d in ("code", "data", "critical") for d in domains
        )

    if "shift_creative" in fb:
        mode = "CREATIVE_EXPLORATORY"
    elif "shift_analytical" in fb:
        mode = "ANALYTICAL_RIGOROUS"
    elif "hybrid" in fb or (has_creative and has_logic):
        mode = "HYBRID_PHASED"
    elif has_creative:
        mode = "CREATIVE_EXPLORATORY"
    else:
        mode = "ANALYTICAL_RIGOROUS"

    if mode == "HYBRID_PHASED":
        directives = [
            "Phase 1 (Logical): lock data model, invariants, API contracts, and edge cases first.",
            "Phase 2 (Creative): elevate visual hierarchy, layout balance, aesthetics, and interactions.",
            "Phase 3 (Verify): run rk_verify.py and rk_vision.py together before claiming done.",
        ]
        phases = [
            {
                "phase": 1,
                "name": "Logical Foundation",
                "posture": "ANALYTICAL_RIGOROUS",
                "focus": "Data contracts, invariants, security, boundary edge cases, typed code.",
            },
            {
                "phase": 2,
                "name": "Creative & Perceptual Craft",
                "posture": "CREATIVE_EXPLORATORY",
                "focus": "Typography, visual hierarchy, color harmony, ergonomic controls, clear narrative.",
            },
            {
                "phase": 3,
                "name": "Cross-Verification & Vision",
                "posture": "SKEPTICAL_VERIFIER",
                "focus": "Run rk_verify.py + rk_vision.py to prove zero runtime, layout, or security gaps.",
            },
        ]
    elif mode == "CREATIVE_EXPLORATORY":
        directives = [
            "Adopt an inventive, design-first posture: bold editorial visual/narrative identity, expressive typography/voice, zero generic AI template slop.",
            "Polish legibility, negative space, contrast, emotional cadence, and pacing before final checks.",
        ]
        phases = [
            {
                "phase": 1,
                "name": "Art Direction & Divergent Craft",
                "posture": "CREATIVE_EXPLORATORY",
                "focus": "Lock bold visual/narrative identity, expressive typography/voice, pacing, zero generic templates.",
            },
            {
                "phase": 2,
                "name": "Sensory Critique & Polish",
                "posture": "CREATIVE_CRITIQUE",
                "focus": "Inspect rendered frames/copy critically, sharpen contrast, timing, rhythm & details before verification.",
            },
        ]
    else:
        directives = [
            "Adopt strict deductive rigor: inspect invariants, boundary cases, types, and failure modes before editing.",
            "Keep changes surgical, deterministic, and backed by adversarial tests.",
        ]
        phases = [
            {
                "phase": 1,
                "name": "Analytical Execution",
                "posture": "ANALYTICAL_RIGOROUS",
                "focus": "Minimal deterministic diff, edge-case coverage, static/runtime oracle pass.",
            }
        ]
    return mode, directives, phases


def _script_cmd_prefix(
    py_runner: str, script_name: str, workspace: Path | None
) -> str:
    if workspace is not None:
        try:
            ws_real = workspace.resolve()
            cwd_real = Path.cwd().resolve()
            script_p = ws_real / ".agents" / "skills" / "reliability-kernel" / "scripts" / script_name
            if ws_real != cwd_real and script_p.is_file():
                return f'{py_runner} "{script_p.as_posix()}" --workspace "{ws_real.as_posix()}"'
        except Exception:
            pass
    return f"{py_runner} .agents/skills/reliability-kernel/scripts/{script_name}"


def _resolve_vision_plan(
    query: str,
    domains: list[str],
    py_runner: str,
    model_vision: str,
    agent_feedback: str | None,
    detected_model: str = "",
    agent_surface: str = "auto",
    manifest: dict[str, Any] | None = None,
    workspace: Path | None = None,
) -> dict[str, Any]:
    tokens = tokenize(query)
    folded_q = fold_accents(query).lower()
    user_pc_override = bool(USER_HOST_SCREEN_RX.search(folded_q))
    needed = (
        user_pc_override
        or any(d in ("ui", "video", "game") for d in domains)
        or bool(tokens & VISION_MEDIA_CUES)
    )
    if not needed:
        return {
            "needed": False,
            "profile": model_vision,
            "recommended_mode": "OFF",
            "surface": "none",
            "surface_reason": "no_visual_task",
            "detected_backends": {},
            "commands": {},
        }

    m_oracles = manifest.get("domain_oracles") if isinstance(manifest, dict) else None
    cached_vis = m_oracles.get("vision") if isinstance(m_oracles, dict) else None
    if isinstance(cached_vis, list):
        vset = {str(x) for x in cached_vis}
        desk_ok = bool(vset & {"desktop_win32", "desktop_macos", "desktop_linux"})
        backends: dict[str, Any] = {
            "web_playwright": "playwright" in vset,
            "image_pillow": "pillow" in vset,
            "video_ffmpeg": "ffmpeg" in vset,
            "desktop_win32": "desktop_win32" in vset,
            "desktop_supported": desk_ok,
        }
    else:
        desk_backend = (
            "win32_uia"
            if (os.name == "nt" and bool(shutil.which("powershell")))
            else (
                "macos_screencapture"
                if (sys.platform == "darwin" and bool(shutil.which("screencapture")))
                else (
                    "linux_screen"
                    if (
                        sys.platform.startswith("linux")
                        and any(shutil.which(x) for x in ("grim", "scrot", "gnome-screenshot", "import"))
                    )
                    else None
                )
            )
        )
        backends = {
            "web_playwright": importlib.util.find_spec("playwright") is not None,
            "image_pillow": importlib.util.find_spec("PIL") is not None,
            "video_ffmpeg": bool(shutil.which("ffmpeg")) and bool(shutil.which("ffprobe")),
            "desktop_win32": os.name == "nt" and bool(shutil.which("powershell")),
            "desktop_supported": desk_backend is not None,
        }

    eff_profile = model_vision
    if eff_profile == "auto":
        env_v = os.environ.get("RK_MODEL_VISION", "").strip().lower()
        if env_v in ("native-strong", "native-weak", "text-only"):
            eff_profile = env_v
        else:
            m_name = (os.environ.get("RK_MODEL_NAME") or detected_model or "").lower()
            # Check text-only and weak tiers BEFORE strong family prefixes (e.g. gemini-2.5-flash-lite)
            if any(k in m_name for k in ("text", "blind", "deepseek-r1", "qwen-coder")):
                eff_profile = "text-only"
            elif any(k in m_name for k in ("flash", "lite", "mini", "haiku", "nano", "small", "7b", "8b", "14b")):
                eff_profile = "native-weak"
            elif any(
                k in m_name
                for k in (
                    "opus",
                    "sonnet",
                    "pro",
                    "gpt-5",
                    "gpt-6",
                    "gpt-4o",
                    "claude-4",
                    "claude-5",
                    "o3",
                    "o4",
                    "hydrogen",
                    "gemini-2",
                    "gemini-3",
                    "gemini-4",
                )
            ):
                eff_profile = "native-strong"
            elif m_name:
                # Named but unknown: assume vision is ordinary and let the kernel look.
                eff_profile = "native-weak"

    fb = (agent_feedback or "").lower()
    if "text_only" in fb or "no_vision" in fb:
        eff_profile = "text-only"
    elif "need_foveal_vision" in fb:
        eff_profile = "native-weak"
    elif "have_strong_vision" in fb:
        eff_profile = "native-strong"

    eff_surface = (
        agent_surface
        if agent_surface != "auto"
        else (os.environ.get("RK_AGENT_SURFACE", "").strip().lower() or "auto")
    )
    ui_cues = {"html", "css", "dashboard", "canvas", "browser", "localhost", "web", "ui", "poster", "affiche", "branding", "palette", "typographie", "typography"}
    media_cues = {
        "video",
        "mp4",
        "mov",
        "ffmpeg",
        "ffprobe",
        "image",
        "png",
        "jpg",
        "jpeg",
        "webp",
        "photo",
        "motion",
        "storyboard",
        "cinematique",
        "cinematic",
        "trailer",
        "teaser",
        "showreel",
        "keynote",
        "60fps",
        "30fps",
    }
    desk_cues = {"desktop", "screen", "ecran", "window", "fenetre", "uia"}
    has_media_file_ext = bool(
        re.search(r"\b[\w./-]+\.(?:png|jpe?g|webp|gif|bmp|mp4|mov|mkv|avi|webm)\b", folded_q)
    )
    has_web_target = bool(
        re.search(r"(?:https?://|\blocalhost\b|\b[\w./-]+\.html?\b)", folded_q)
    )

    if user_pc_override:
        vision_surface = "host_desktop"
        surface_reason = "explicit_user_pc_override"
    elif (domains and domains[0] == "video") or (
        has_media_file_ext and not has_web_target
    ) or (
        bool(tokens & media_cues) and "ui" not in domains and not bool(tokens & ui_cues)
    ):
        vision_surface = "media_file"
        surface_reason = "media_artifact"
    elif eff_surface == "none" or (
        eff_surface == "auto" and not backends["web_playwright"] and bool(tokens & desk_cues)
    ):
        vision_surface = "host_desktop"
        surface_reason = "no_agent_browser_fallback" if eff_surface == "none" else "host_desktop_target"
    else:
        vision_surface = "agent_browser"
        surface_reason = "agent_browser_surface"

    if eff_profile == "native-strong":
        rec_mode = "COMPANION_GEOMETRY"
    elif eff_profile == "text-only":
        rec_mode = "TEXT_FOVEAL_ASSIST"
    elif eff_profile == "native-weak":
        rec_mode = "FULL_FOVEAL_ASSIST"
    else:
        rec_mode = "NEGOTIATE"

    v_base = _script_cmd_prefix(py_runner, "rk_vision.py", workspace)
    if rec_mode == "COMPANION_GEOMETRY":
        detail_flag = "companion"
    elif rec_mode == "TEXT_FOVEAL_ASSIST":
        detail_flag = "text"
    else:
        detail_flag = "foveal"
    # Weak and blind models need the crawl. A strong model gets the same pass,
    # still one brief line when the page is clean.
    web_extra = " --explore"
    return {
        "needed": True,
        "profile": eff_profile,
        "recommended_mode": rec_mode,
        "surface": vision_surface,
        "surface_reason": surface_reason,
        "detected_backends": backends,
        "commands": {
            "web": f"{v_base} --mode web --target <html_or_url> --detail {detail_flag}{web_extra} --brief",
            "image": f"{v_base} --mode image --target <image_path> --detail {detail_flag} --brief",
            "video": f"{v_base} --mode video --target <video_path> --detail {detail_flag} --brief",
            "desktop": f"{v_base} --mode desktop --detail {detail_flag} --approve-desktop --brief",
            "watch": f"{v_base} --mode watch --target <html_img_or_video> --detail {detail_flag}",
            "live": f"{v_base} --mode live --brief",
        },
    }


def _build_repo_map(ws: Path | None, max_files: int = 20) -> list[dict[str, Any]]:
    if ws is None or not ws.is_dir():
        return []
    skip = {
        ".git",
        ".rk",
        ".agents",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "docs",
        "target",
        "dist",
        "build",
        ".pytest_cache",
        ".mypy_cache",
    }
    exts = (".py", ".js", ".mjs", ".ts", ".tsx", ".html", ".htm", ".sql")
    candidates: list[tuple[bool, str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(ws):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip and not d.startswith(".")
        )
        for fn in sorted(filenames):
            if not fn.lower().endswith(exts):
                continue
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > 200_000:
                    continue
            except OSError:
                continue
            rel = p.relative_to(ws).as_posix()
            candidates.append((rel.startswith(("tests/", "benchmarks/")), rel, p))
            if len(candidates) >= 120:
                break
        if len(candidates) >= 120:
            break
    candidates.sort(key=lambda t: (t[0], t[1]))
    entries: list[dict[str, Any]] = []
    ast_mod: Any | None = None
    for _, rel, p in candidates[:max_files]:
        item: dict[str, Any] = {"path": rel}
        if p.suffix == ".py":
            if ast_mod is None:
                import ast

                ast_mod = ast
            syms: list[str] = []
            try:
                tree = ast_mod.parse(p.read_text(encoding="utf-8", errors="ignore"))
                for node in tree.body:
                    if isinstance(node, (ast_mod.FunctionDef, ast_mod.AsyncFunctionDef, ast_mod.ClassDef)):
                        syms.append(node.name)
                        if len(syms) >= 6:
                            break
            except Exception:
                pass
            if syms:
                item["symbols"] = syms
        elif p.suffix.lower() in (".html", ".htm"):
            txt = p.read_text(encoding="utf-8", errors="ignore")[:32_000]
            ids = re.findall(r'\bid\s*=\s*["\']([A-Za-z0-9_:-]+)["\']', txt)
            item["dom_ids"] = len(set(ids))
        entries.append(item)
    return entries


def _compute_tier(domain: str, path_mode: str, query: str) -> tuple[str, bool, str]:
    if path_mode == "FAST_PATH":
        return "TIER_0_DIRECT", False, "none"

    folded = fold_accents(query).lower()
    tokens = tokenize(query)
    is_multi = (
        len(query) > 280
        or bool(tokens & RIGOROUS_MULTI_CUES)
        or "all modules" in folded
        or "tous les modules" in folded
    )
    if domain in ("critical", "game") or is_multi:
        return "TIER_2_RIGOROUS", True, "required"

    if domain in ("video", "writing"):
        return "TIER_1_LEAN", False, "required_on_subjective_or_retry"

    return "TIER_1_LEAN", False, "skip_if_oracle_green_first_try"


def _extract_quarantined_items(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    quarantined: list[dict[str, Any]] = []
    for sk in manifest.get("skills", []):
        if isinstance(sk, dict) and sk.get("security_status") != "TRUSTED":
            quarantined.append(
                {
                    "kind": "skill",
                    "id": sk.get("id"),
                    "path": sk.get("path"),
                    "security_status": sk.get("security_status"),
                    "rules": [
                        f.get("rule")
                        for f in sk.get("findings", [])
                        if isinstance(f, dict) and f.get("rule")
                    ],
                }
            )
    for ag in manifest.get("subagents", []):
        if isinstance(ag, dict) and ag.get("security_status") not in (None, "TRUSTED"):
            quarantined.append(
                {
                    "kind": "subagent",
                    "id": ag.get("name"),
                    "path": ag.get("path"),
                    "security_status": ag.get("security_status"),
                    "rules": [
                        f.get("rule")
                        for f in ag.get("findings", [])
                        if isinstance(f, dict) and f.get("rule")
                    ],
                }
            )
    for srv in manifest.get("mcp_servers", []):
        if not isinstance(srv, dict):
            continue
        for t in srv.get("tools", []):
            if isinstance(t, dict) and t.get("security_status") != "TRUSTED":
                quarantined.append(
                    {
                        "kind": "mcp_tool",
                        "id": t.get("canonical_id"),
                        "security_status": t.get("security_status"),
                        "rules": [
                            f.get("rule")
                            for f in t.get("findings", [])
                            if isinstance(f, dict) and f.get("rule")
                        ],
                    }
                )
    return quarantined


def _load_relevant_lessons(ws: Path | None, domains: list[str]) -> list[str]:
    if ws is None:
        return []
    lp = ws / ".rk" / "lessons.json"
    if not lp.is_file():
        return []
    try:
        doc = json.loads(lp.read_text(encoding="utf-8"))
        items = doc.get("lessons") if isinstance(doc, dict) else []
        if not isinstance(items, list):
            return []
    except Exception:
        return []
    dom_set = set(domains)
    out: list[str] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        if it.get("domain") in dom_set:
            txt = " ".join(str(it.get("lesson") or "").split())[:120]
            if txt and txt not in out:
                out.append(txt)
            if len(out) >= 3:
                break
    return out


def _clip_use(text: object, limit: int = 64) -> str:
    flat = " ".join(str(text or "").split())
    if len(flat) <= limit:
        return flat
    return flat[: limit - 3].rstrip() + "..."


def _toolbox_index(manifest: dict[str, Any]) -> list[dict[str, str]]:
    """Every trusted skill and connector, one short line. Not their schemas."""
    rows: list[dict[str, str]] = []
    for sk in manifest.get("skills", []):
        if not isinstance(sk, dict) or sk.get("security_status") != "TRUSTED":
            continue
        sid = str(sk.get("id") or "")
        if not sid or sid == "reliability-kernel":
            continue
        rows.append(
            {"kind": "skill", "id": sid, "use": _clip_use(sk.get("description", ""))}
        )
    for srv in manifest.get("mcp_servers", []):
        if not isinstance(srv, dict):
            continue
        for tool in srv.get("tools", []):
            if not isinstance(tool, dict) or tool.get("security_status") != "TRUSTED":
                continue
            cid = str(tool.get("canonical_id") or "")
            if not cid:
                continue
            rows.append(
                {
                    "kind": "mcp",
                    "id": cid,
                    "use": _clip_use(tool.get("description", "")),
                }
            )
    rows.sort(key=lambda row: (row["kind"], row["id"]))
    return rows


def route(
    query: str,
    manifest: dict[str, Any],
    max_skills: int = 2,
    max_mcp: int = 3,
    workspace: Path | None = None,
    model_vision: str = "auto",
    agent_feedback: str | None = None,
    include_map: bool = True,
    agent_surface: str = "auto",
) -> dict[str, Any]:
    domain, path_mode, effort = classify(query)
    domains = _compute_domains(query, domain)
    tier, state_required, evaluator_policy = _compute_tier(domain, path_mode, query)
    quarantined_items = _extract_quarantined_items(manifest)
    py_runner = _detect_python_runner(manifest)
    det_model = str(manifest.get("detected_model") or "")

    if path_mode == "FAST_PATH":
        vision_fast = _resolve_vision_plan(
            query,
            domains,
            py_runner,
            model_vision,
            agent_feedback,
            detected_model=det_model,
            agent_surface=agent_surface,
            manifest=manifest,
            workspace=workspace,
        )
        fast_dir = (
            f"Inspect requested visual surface ({vision_fast['surface']}). "
            "Obtain explicit user consent before host_desktop capture, then run vision_plan.cmd."
            if vision_fast["needed"]
            else (
                "Answer directly and naturally. Skip plans, checklists, "
                "external state, and tool schemas."
            )
        )
        return {
            "domain": domain,
            "domains": domains,
            "mode": "FAST_PATH",
            "tier": tier,
            "cognitive_mode": "CREATIVE_EXPLORATORY" if (tokenize(query) & CREATIVE_LITERARY_CUES) else "DIRECT_PROSE",
            "state_required": False,
            "evaluator_policy": "none",
            "recommended_effort": "low",
            "selected_clis": [],
            "selected_skills": [],
            "selected_mcp_lazy": [],
            "quality_rubric": [],
            "vision_plan": vision_fast if vision_fast["needed"] else {"needed": False, "recommended_mode": "OFF", "surface": "none"},
            "quarantined_items": quarantined_items,
            "oracle": None,
            "directive": fast_dir,
        }

    q_tokens = tokenize(query)
    clis_avail = manifest.get("clis", {})
    selected_clis: list[str] = []
    for d_item in domains:
        for c in CLI_DOMAIN_MAP.get(d_item, []):
            if (
                c not in selected_clis
                and isinstance(clis_avail, dict)
                and clis_avail.get(c, {}).get("available")
            ):
                selected_clis.append(c)
                if len(selected_clis) >= 4:
                    break
        if len(selected_clis) >= 4:
            break

    video_skill_cues = {
        "video",
        "mp4",
        "mov",
        "ffmpeg",
        "motion",
        "storyboard",
        "showreel",
        "trailer",
        "teaser",
        "keynote",
        "soundtrack",
        "60fps",
        "30fps",
    }
    generic_skill_tokens = {
        "design",
        "art",
        "direction",
        "typography",
        "layout",
        "studio",
        "creative",
        "interactive",
        "production",
        "with",
        "pour",
        "avec",
    }
    ranked_skills: list[tuple[float, str]] = []
    for sk in manifest.get("skills", []):
        if sk.get("security_status") != "TRUSTED" or sk.get("id") == "reliability-kernel":
            continue
        sk_id_toks = tokenize(str(sk.get("id", "")))
        if (
            bool(sk_id_toks & {"video", "motion", "ffmpeg"})
            and "video" not in domains
            and not bool(q_tokens & video_skill_cues)
        ):
            continue
        sk_tokens = tokenize(f"{sk.get('id', '')} {sk.get('description', '')}")
        matched_sk = q_tokens & sk_tokens
        specific_sk = matched_sk - generic_skill_tokens
        overlap = len(specific_sk) if specific_sk else (len(matched_sk) if len(matched_sk) >= 2 and bool(sk_id_toks & set(domains)) else 0)
        if overlap > 0:
            ranked_skills.append((round(overlap / max(1, len(q_tokens)), 4), sk["id"]))
    ranked_skills.sort(reverse=True)

    ranked_mcp: list[tuple[float, str]] = []
    for srv in manifest.get("mcp_servers", []):
        for t in srv.get("tools", []):
            if t.get("security_status") != "TRUSTED":
                continue
            t_tokens = tokenize(
                f"{srv.get('server', '')} {t.get('name', '')} {t.get('description', '')}"
            )
            matched = q_tokens & t_tokens
            total_overlap = len(matched)
            specific_overlap = len(matched - GENERIC_MCP_STOPWORDS)
            if specific_overlap >= 1 or total_overlap >= 2:
                score = round(
                    (specific_overlap * 2.0 + total_overlap) / max(1, len(q_tokens)),
                    4,
                )
                ranked_mcp.append((score, t["canonical_id"]))
    ranked_mcp.sort(reverse=True)

    cog_mode, cog_directives, exec_phases = _compute_cognitive_posture(query, domains, agent_feedback)
    scope_disc = _assess_scope_discernment(query, domain, path_mode)
    if scope_disc is not None:
        tier = "TIER_2_RIGOROUS"
        state_required = True
        evaluator_policy = "required"
        cog_mode = "HYBRID_PHASED"
        cog_directives = [
            scope_disc["directive"],
            *cog_directives,
        ]
        exec_phases = [
            {
                "phase": 1,
                "name": "Clarification & App Blueprint",
                "posture": "CLARIFY_AND_ARCHITECT",
                "focus": "Resolve ambiguities via clarification_questions and lock 7-pillar blueprint before coding.",
            },
            {
                "phase": 2,
                "name": "Foundation, Persistence & UI Craft",
                "posture": "HYBRID_PHASED",
                "focus": "Implement typed domain models, error states, security checks, and accessible UI.",
            },
            {
                "phase": 3,
                "name": "Cross-Verification & Vision",
                "posture": "SKEPTICAL_VERIFIER",
                "focus": "Run rk_verify.py + rk_vision.py --explore + independent-evaluator before done.",
            },
        ]
    vision_plan = _resolve_vision_plan(
        query,
        domains,
        py_runner,
        model_vision,
        agent_feedback,
        detected_model=det_model,
        agent_surface=agent_surface,
        manifest=manifest,
        workspace=workspace,
    )

    rubric = list(QUALITY_RUBRICS.get(domain, QUALITY_RUBRICS["code"]))
    if domain == "ui" and cog_mode == "CREATIVE_EXPLORATORY" and rubric:
        rubric[0] = (
            "Set bold editorial art direction (typography, whitespace, zero card slop; balanced grid, no overflow)."
        )
    for extra_d in domains[1:]:
        extra_r = QUALITY_RUBRICS.get(extra_d, [])
        if extra_r and extra_r[0] not in rubric:
            rubric.append(extra_r[0])

    neg_q: str | None = None
    if vision_plan["recommended_mode"] == "NEGOTIATE":
        neg_q = (
            "Native vision -> --detail companion --explore --brief (X-ray only); "
            "weak -> --detail foveal --brief; text-only -> --detail text --brief."
        )

    dialog = {
        "protocol_version": "0.1",
        "to_agent": (
            f"Domains={domains} | Tier={tier} | Cognitive={cog_mode} | "
            f"Vision={vision_plan['recommended_mode']} | Surface={vision_plan.get('surface')}."
        ),
        "negotiation_question": neg_q,
        "agent_feedback_ack": f"Adjusted via feedback: {agent_feedback}" if agent_feedback else None,
    }

    post_eval = (
        "independent-evaluator"
        if evaluator_policy in ("required", "required_on_subjective_or_retry")
        else None
    )
    oracle_cmd = f"{_script_cmd_prefix(py_runner, 'rk_verify.py', workspace)} --domain {domain}"
    if domain == "ui" and vision_plan["detected_backends"].get("web_playwright"):
        oracle_cmd += " --live"
    oracle_cmd += " --brief"

    out: dict[str, Any] = {
        "domain": domain,
        "domains": domains,
        "mode": path_mode,
        "tier": tier,
        "cognitive_mode": cog_mode,
        "cognitive_directives": cog_directives,
        "execution_phases": exec_phases,
        "state_required": state_required,
        "evaluator_policy": evaluator_policy,
        "recommended_effort": effort,
        "post_milestone_evaluator": post_eval,
        "selected_clis": selected_clis,
        "selected_skills": [s[1] for s in ranked_skills[:max_skills]],
        "selected_mcp_lazy": [m[1] for m in ranked_mcp[:max_mcp]],
        "quality_rubric": rubric,
        "vision_plan": vision_plan,
        "kernel_dialog": dialog,
        "oracle": oracle_cmd,
        "quarantined_alert": len(quarantined_items) > 0
        or manifest.get("quarantined_count", 0) > 0
        or manifest.get("drift_detected", False),
        "quarantined_items": quarantined_items,
        "batch_hint": (
            "Batch independent reads/edits in parallel; run oracle once; "
            "skip rk_state on TIER_1_LEAN."
        ),
    }
    if scope_disc is not None:
        out["scope_discernment"] = scope_disc
    lessons = _load_relevant_lessons(workspace, domains)
    if lessons:
        out["verified_lessons"] = lessons
    toolbox = _toolbox_index(manifest)
    if toolbox:
        out["toolbox"] = toolbox
        out["toolbox_rule"] = (
            "toolbox is every trusted skill and connector. "
            "selected_* are the best matches, not the only ones. "
            "Open only the skill this task needs."
        )
    if include_map:
        rmap = _build_repo_map(workspace)
        if rmap:
            out["repo_map"] = rmap
    return out


def _workspace_inputs_changed(ws: Path, manifest_path: Path, m_mtime: float) -> bool:
    watch_files = [
        ws / ".agents" / "mcp_config.json",
        ws / ".mcp.json",
        ws / ".cursor" / "mcp.json",
        ws / ".gemini" / "settings.json",
        ws / ".rk" / "capabilities.lock.json",
    ]
    for wf in watch_files:
        if wf.is_file() and wf.stat().st_mtime > m_mtime:
            return True

    agents_dir = ws / ".agents" / "agents"
    if agents_dir.is_dir():
        for ag in agents_dir.glob("*.md"):
            if ag.is_file() and ag.stat().st_mtime > m_mtime:
                return True

    skill_bases = (
        ws / ".agents" / "skills",
        ws / ".agent" / "skills",
        ws / ".claude" / "skills",
        ws / ".cursor" / "skills",
        ws / ".github" / "skills",
        ws / ".gemini" / "skills",
    )
    resolved_skills: set[Path] = set()
    for base in skill_bases:
        if not base.is_dir():
            continue
        for smd in base.glob("*/SKILL.md"):
            resolved_skills.add(smd.resolve())
            for item in smd.parent.rglob("*"):
                if "__pycache__" in item.parts:
                    continue
                if item.is_file() and item.stat().st_mtime > m_mtime:
                    return True

    try:
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        ws_manifest_skills = [
            s
            for s in manifest_data.get("skills", [])
            if isinstance(s, dict) and not str(s.get("scope", "")).startswith("global-")
        ]
        if len(resolved_skills) != len(ws_manifest_skills):
            return True
    except Exception:
        return True

    return False


def _maybe_preflight(
    ws: Path, manifest_path: Path, scope: str, refresh: bool
) -> None:
    stale = True
    if manifest_path.is_file() and not refresh:
        m_mtime = manifest_path.stat().st_mtime
        stale = (time.time() - m_mtime) > 600.0 or _workspace_inputs_changed(
            ws, manifest_path, m_mtime
        )
    if not stale:
        return
    discover_script = Path(__file__).with_name("rk_discover.py")
    if not discover_script.is_file():
        return
    import subprocess

    subprocess.run(
        [
            sys.executable,
            str(discover_script),
            "--mode",
            "bootstrap",
            "--scope",
            scope,
            "--workspace",
            str(ws),
        ],
        cwd=str(ws),
        capture_output=True,
        timeout=30,
    )


def _select_primary_vision_cmd(
    query: str, domain: str, commands: dict[str, Any], surface: str = ""
) -> str:
    if surface == "host_desktop":
        return str(commands.get("desktop") or commands.get("web", ""))
    q_toks = tokenize(query)
    if domain == "video" or bool(
        q_toks
        & {
            "video",
            "mp4",
            "mov",
            "ffmpeg",
            "ffprobe",
            "montage",
            "codec",
            "ebur128",
            "motion",
            "storyboard",
            "cinematique",
            "cinematic",
            "trailer",
            "teaser",
            "showreel",
            "keynote",
            "60fps",
            "30fps",
        }
    ):
        key = "video"
    elif bool(q_toks & {"desktop", "screen", "ecran", "window", "fenetre", "uia"}):
        key = "desktop"
    elif bool(q_toks & {"image", "png", "jpg", "jpeg", "webp", "photo"}) and domain != "ui":
        key = "image"
    else:
        key = "web"
    return str(commands.get(key) or commands.get("web", ""))


def _compact_cli_view(query: str, decision: dict[str, Any]) -> dict[str, Any]:
    """Shrinks CLI JSON output (~75% smaller) without altering route() return schema."""
    domain = str(decision.get("domain", "code"))
    vp = decision.get("vision_plan", {})
    if isinstance(vp, dict) and vp.get("needed"):
        surf = str(vp.get("surface") or "agent_browser")
        compact_vp: dict[str, Any] = {
            "needed": True,
            "mode": vp.get("recommended_mode"),
            "surface": surf,
            "cmd": _select_primary_vision_cmd(
                query, domain, vp.get("commands", {}), surface=surf
            ),
        }
    else:
        compact_vp = {"needed": False}

    if decision.get("mode") == "FAST_PATH":
        return {
            "domain": domain,
            "mode": "FAST_PATH",
            "tier": decision.get("tier", "TIER_0_DIRECT"),
            "cognitive_mode": decision.get("cognitive_mode", "DIRECT_PROSE"),
            "vision_plan": compact_vp,
            "quarantined_items": decision.get("quarantined_items", []),
            "directive": decision.get("directive", ""),
        }

    kd = decision.get("kernel_dialog", {})
    dialog_parts: list[str] = []
    if isinstance(kd, dict):
        for k in ("negotiation_question", "agent_feedback_ack"):
            val = kd.get(k)
            if val:
                dialog_parts.append(str(val).strip())

    tier_val = str(decision.get("tier", "TIER_1_LEAN"))
    out: dict[str, Any] = {
        "domain": domain,
        "domains": decision.get("domains", [domain]),
        "mode": decision.get("mode", "SLOW_PATH"),
        "tier": tier_val,
        "cognitive_mode": decision.get("cognitive_mode", "ANALYTICAL_RIGOROUS"),
        "state_required": bool(decision.get("state_required")),
        "evaluator_policy": decision.get("evaluator_policy", "skip_if_oracle_green_first_try"),
        "quality_rubric": list(decision.get("quality_rubric", []))[:3],
        "vision_plan": compact_vp,
        "dialog": " ".join(dialog_parts) or "Proceed per cognitive_mode.",
        "cli_rule": "Black-box: no rk_*.py/SKILL.md reads.",
        "oracle": decision.get("oracle"),
        "quarantined_items": decision.get("quarantined_items", []),
    }
    if decision.get("quarantined_alert"):
        out["quarantined_alert"] = True
    if decision.get("cognitive_mode") in ("HYBRID_PHASED", "CREATIVE_EXPLORATORY") and decision.get("execution_phases"):
        out["execution_phases"] = [
            {"phase": p.get("phase"), "posture": p.get("posture")}
            for p in decision["execution_phases"]
            if isinstance(p, dict)
        ]
    for opt_k in ("selected_skills", "selected_mcp_lazy", "verified_lessons", "scope_discernment"):
        val = decision.get(opt_k)
        if val:
            out[opt_k] = val
    box = decision.get("toolbox")
    if isinstance(box, list) and box:
        out["toolbox"] = box
        rule = decision.get("toolbox_rule")
        if isinstance(rule, str) and rule:
            out["toolbox_rule"] = rule
    rmap = decision.get("repo_map")
    if isinstance(rmap, list) and rmap:
        compact_map: list[dict[str, Any]] = []
        for entry in rmap[:5]:
            if not isinstance(entry, dict):
                continue
            c_entry: dict[str, Any] = {"path": entry.get("path")}
            if isinstance(entry.get("symbols"), list) and entry["symbols"]:
                c_entry["symbols"] = entry["symbols"][:3]
            if "dom_ids" in entry:
                c_entry["dom_ids"] = entry["dom_ids"]
            compact_map.append(c_entry)
        out["repo_map"] = compact_map
    return out


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="reliability-kernel deterministic hybrid router v0.1"
    )
    parser.add_argument("--query", required=True)
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--max-skills", type=int, default=2)
    parser.add_argument("--max-mcp", type=int, default=3)
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Auto-run rk_discover bootstrap if manifest is missing, stale, or workspace changed",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Force fresh discovery during --preflight",
    )
    parser.add_argument(
        "--scope",
        choices=("all", "workspace"),
        default="workspace",
        help="Discovery scope when --preflight executes rk_discover",
    )
    parser.add_argument(
        "--model-vision",
        choices=("auto", "native-strong", "native-weak", "text-only"),
        default="auto",
        help="AI agent native vision capability profile for adaptive visual assistance",
    )
    parser.add_argument(
        "--agent-feedback",
        default=None,
        help="Bidirectional steering signal from agent (e.g. need_foveal_vision, have_strong_vision, shift_creative, shift_analytical)",
    )
    parser.add_argument(
        "--agent-surface",
        choices=("auto", "browser", "none"),
        default="auto",
        help="Visual runtime surface owned by agent (auto, browser, none)",
    )
    parser.add_argument(
        "--no-map",
        action="store_true",
        help="Omit compact repository map from output",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Print verbose uncompacted JSON output",
    )
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    manifest_path = ws / ".rk" / "capabilities.manifest.json"
    if args.preflight:
        _maybe_preflight(ws, manifest_path, args.scope, args.refresh)

    manifest = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.is_file()
        else {}
    )
    decision = route(
        args.query,
        manifest,
        max_skills=max(0, min(args.max_skills, 3)),
        max_mcp=max(0, min(args.max_mcp, 5)),
        workspace=ws,
        model_vision=args.model_vision,
        agent_feedback=args.agent_feedback,
        include_map=not args.no_map,
        agent_surface=args.agent_surface,
    )
    if args.pretty:
        print(json.dumps(decision, indent=2, ensure_ascii=False))
    else:
        print(
            json.dumps(
                _compact_cli_view(args.query, decision),
                separators=(",", ":"),
                ensure_ascii=False,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
