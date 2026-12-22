"""Shared access to the curated resources catalog + a compact "knowledge brief".

The catalog (app/data/resources.json) is generated from two public repos
(awesome-bugbounty-tools, Claude-BugHunter). This module loads it once and
derives bounded text summaries that are injected into the AI prompts so the
agent reasons with the full tool arsenal and vuln-class techniques.

SAFETY: this only informs the AI's *reasoning* (plans, hypotheses, analysis,
guides). The executor still runs ONLY whitelisted binaries from tools.TOOLS and
validates every target against scope — nothing here widens what can run.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parent / "data" / "resources.json"

_catalog: dict | None = None
_brief_cache: dict[str, str] = {}


def load() -> dict:
    global _catalog
    if _catalog is None:
        _catalog = json.loads(DATA_FILE.read_text(encoding="utf-8")) if DATA_FILE.exists() else {}
    return _catalog


def available() -> bool:
    return bool(load())


# Map a playbook/finding category to the arsenal groups worth citing in a guide.
_CATEGORY_GROUPS = {
    "idor": ("Insecure Direct Object References", "Parameters", "Fuzzing"),
    "bfla": ("Insecure Direct Object References", "Parameters", "Vulnerability Scanners"),
    "ssrf": ("Server Side Request Forgery",),
    "sqli": ("SQL Injection",),
    "xss": ("XSS Injection",),
    "open_redirect": ("Open Redirect", "Links"),
    "ssti": ("SSTI Injection",),
    "lfi": ("Directory Traversal", "File Inclusion"),
    "xxe": ("XXE Injection",),
    "auth": ("JSON Web Token", "Passwords"),
    "csrf": ("CSRF Injection",),
    "upload": ("Vulnerability Scanners",),
    "rce": ("Command Injection", "Insecure Deserialization"),
    "cors": ("CORS Misconfiguration",),
    "race": ("Race Condition",),
    "takeover": ("Subdomain Takeover", "Subdomain Enumeration"),
    "secrets": ("Secrets", "Git", "Links"),
    "jwt": ("JSON Web Token",),
    "business_logic": ("Business Logic",),
    "insecure_deserialization": ("Insecure Deserialization",),
    "auth_reset": ("JSON Web Token", "Passwords"),
}


def _iter_groups():
    for cat in load().get("arsenal", {}).get("categories", []):
        for g in cat.get("groups", []):
            yield cat.get("category", ""), g


def tools_for(category: str, limit: int = 10) -> list[dict]:
    """Representative tools (name+url+desc) relevant to a finding/playbook category."""
    wanted = _CATEGORY_GROUPS.get(category or "")
    if not wanted:
        return []
    out, seen = [], set()
    for _, g in _iter_groups():
        if g.get("group") in wanted:
            for t in g.get("tools", []):
                if t["name"] not in seen:
                    seen.add(t["name"])
                    out.append(t)
    return out[:limit]


def tools_hint(category: str, limit: int = 8) -> str:
    """One-line 'herramientas que suelen usarse' hint for a guide/finding category."""
    tools = tools_for(category, limit)
    if not tools:
        return ""
    names = ", ".join(t["name"] for t in tools)
    return (f"Herramientas típicas para este tipo de fallo (elige la que proceda; úsalas solo "
            f"contra objetivos in-scope): {names}.")


def knowledge_brief(max_tools_per_group: int = 6, max_skills: int = 70,
                    max_skill_desc: int = 130) -> str:
    """Compact, bounded reference of the arsenal + hunt techniques for AI prompts."""
    key = f"{max_tools_per_group}:{max_skills}:{max_skill_desc}"
    if key in _brief_cache:
        return _brief_cache[key]
    cat = load()
    if not cat:
        _brief_cache[key] = ""
        return ""
    lines = [
        "BASE DE CONOCIMIENTO (catálogo de la comunidad). Úsala para elegir la técnica y la "
        "herramienta adecuadas y para proponer comandos manuales realistas. NOTA: el ejecutor "
        "automático solo corre las herramientas del registro interno; el resto son para pasos "
        "manuales que el investigador ejecutará.",
        "",
        "— ARSENAL DE HERRAMIENTAS por categoría —",
    ]
    for cat_name, g in _iter_groups():
        tools = g.get("tools", [])
        if not tools:
            continue
        names = ", ".join(t["name"] for t in tools[:max_tools_per_group])
        extra = f" (+{len(tools) - max_tools_per_group} más)" if len(tools) > max_tools_per_group else ""
        lines.append(f"- {cat_name} · {g.get('group')}: {names}{extra}")

    skills = [s for s in cat.get("bughunter", {}).get("skills", [])
              if str(s.get("name", "")).startswith("hunt-")]
    if skills:
        lines += ["", "— TÉCNICAS DE CAZA por clase de vulnerabilidad (Claude BugHunter) —"]
        for s in skills[:max_skills]:
            desc = re.sub(r"\s+", " ", s.get("desc", "")).strip()
            if len(desc) > max_skill_desc:
                desc = desc[:max_skill_desc].rsplit(" ", 1)[0] + "…"
            lines.append(f"- {s['name']}: {desc}")
    text = "\n".join(lines)
    _brief_cache[key] = text
    return text
