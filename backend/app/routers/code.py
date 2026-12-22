from fastapi import APIRouter, HTTPException

from .. import code_analysis, db

router = APIRouter(prefix="/api", tags=["code"])


@router.post("/projects/{pid}/code-review")
def code_review(pid: str):
    """Analiza el repositorio in-scope (Otro activo) con reglas OWASP Top 10 y guarda hallazgos."""
    project = db.row_out(db.get("projects", pid))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    result = code_analysis.analyze_project(project)
    if isinstance(result, dict) and result.get("error"):
        raise HTTPException(400, result["error"])
    return result
