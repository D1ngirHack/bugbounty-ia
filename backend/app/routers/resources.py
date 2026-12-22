"""Curated bug bounty resources: tool arsenal + Claude BugHunter skills.

The catalog is a static JSON bundled with the app (app/data/resources.json),
generated from two public repositories (credited in the payload):
  - vavkamil/awesome-bugbounty-tools  (tool arsenal, CC0-1.0)
  - elementalsouls/Claude-BugHunter   (Claude Code skills, MIT)

It is served read-only; nothing here touches a target.
"""
from fastapi import APIRouter, HTTPException

from .. import payloads, resources_data

router = APIRouter(prefix="/api", tags=["resources"])


@router.get("/resources")
def get_resources():
    """Full curated catalog (tool arsenal + Claude BugHunter skills/commands)."""
    data = resources_data.load()
    if not data:
        raise HTTPException(503, "Catálogo de recursos no disponible.")
    return data


@router.get("/payloads")
def get_payloads():
    """Galería de payloads de bug bounty agrupada por tipo de vulnerabilidad."""
    return payloads.all_payloads()


@router.get("/payloads/suggest")
def suggest_payloads(text: str = ""):
    """Sugiere payloads según el tipo/título de un hallazgo."""
    cats = payloads.detect_categories(text)
    items = [p for p in payloads.PAYLOADS if p["category"] in cats]
    return {"categories": cats, "payloads": items}


@router.get("/payloads/{category}")
def get_payloads_by_category(category: str):
    """Payloads concretos de una categoría (xss, sqli, ssrf, lfi, ssti…)."""
    items = payloads.by_category(category)
    if not items:
        raise HTTPException(404, f"Categoría de payloads no encontrada: {category}")
    return {"category": category, "payloads": items}

