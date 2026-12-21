import shutil
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .. import agent, db, pdf_report

router = APIRouter(prefix="/api", tags=["reports"])

USER_GUIDE_PDF = Path(__file__).resolve().parents[3] / "docs" / "Guia-Uso-BugBounty-AI.pdf"


class ReportIn(BaseModel):
    finding_ids: list[str] = []
    language: str = "en"


@router.post("/projects/{pid}/report")
async def generate_report(pid: str, body: ReportIn):
    project = db.row_out(db.get("projects", pid))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    if body.language not in ("en", "es"):
        raise HTTPException(400, "Idioma debe ser 'en' o 'es'")
    if body.finding_ids:
        findings = [db.row_out(db.get("findings", fid)) for fid in body.finding_ids]
        findings = [f for f in findings if f and f["project_id"] == pid]
    else:
        findings = [db.row_out(r) for r in db.query(
            "SELECT * FROM findings WHERE project_id = ?", (pid,))]
    if not findings:
        raise HTTPException(400, "No hay hallazgos para incluir en el reporte.")
    narrative = await agent.write_report_narrative(project, findings, body.language)
    path = pdf_report.build_report(project, findings, body.language, narrative=narrative)
    # Also drop a copy into the tidy per-project workspace (Proyectos/<name>/reportes).
    dirs = db.ensure_project_dirs(project["name"])
    if dirs.get("reportes"):
        try:
            shutil.copy2(str(path), str(dirs["reportes"] / path.name))
        except OSError:
            pass
    return {"file": path.name, "url": f"/api/reports/{path.name}", "findings": len(findings)}


@router.get("/user-guide.pdf")
def user_guide():
    """Step-by-step platform user guide (Spanish PDF, generated with scripts/build_user_guide.py)."""
    if not USER_GUIDE_PDF.exists():
        raise HTTPException(404, "Guía de uso no generada. Ejecuta backend/scripts/build_user_guide.py")
    return FileResponse(str(USER_GUIDE_PDF), media_type="application/pdf",
                        filename="Guia-Uso-BugBounty-AI.pdf")


@router.get("/reports/{filename}")
def download_report(filename: str):
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(400, "Nombre de archivo inválido")
    path = db.REPORTS_DIR / filename
    if not path.exists():
        raise HTTPException(404, "Reporte no encontrado")
    return FileResponse(str(path), media_type="application/pdf", filename=filename)


@router.get("/projects/{pid}/reports")
def list_reports(pid: str):
    files = sorted(db.REPORTS_DIR.glob(f"report-{pid}-*.pdf"), reverse=True)
    return [{"file": f.name, "url": f"/api/reports/{f.name}",
             "size": f.stat().st_size, "created": f.stat().st_mtime} for f in files]
