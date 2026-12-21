"""Curated bug bounty resources: tool arsenal + Claude BugHunter skills.

The catalog is a static JSON bundled with the app (app/data/resources.json),
generated from two public repositories (credited in the payload):
  - vavkamil/awesome-bugbounty-tools  (tool arsenal, CC0-1.0)
  - elementalsouls/Claude-BugHunter   (Claude Code skills, MIT)

It is served read-only; nothing here touches a target.
"""
from fastapi import APIRouter, HTTPException

from .. import resources_data

router = APIRouter(prefix="/api", tags=["resources"])


@router.get("/resources")
def get_resources():
    """Full curated catalog (tool arsenal + Claude BugHunter skills/commands)."""
    data = resources_data.load()
    if not data:
        raise HTTPException(503, "Catálogo de recursos no disponible.")
    return data
