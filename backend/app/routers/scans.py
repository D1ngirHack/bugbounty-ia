import asyncio
import json

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import agent, db

router = APIRouter(prefix="/api", tags=["scans"])


class ScanIn(BaseModel):
    objective: str = ""
    phases: list[str] = ["recon", "discovery", "scan"]


class ManualOutput(BaseModel):
    output: str


@router.post("/projects/{pid}/scans")
async def start_scan(pid: str, body: ScanIn):
    project = db.row_out(db.get("projects", pid))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    if not project["in_scope"]:
        raise HTTPException(400, "Define primero el scope in-scope del programa.")
    phases = [p for p in body.phases if p in ("recon", "discovery", "js", "scan", "vuln")]
    if not phases:
        raise HTTPException(400, "Selecciona al menos una fase.")
    scan = db.insert("scans", {
        "project_id": pid, "objective": body.objective, "phases": phases, "status": "pending",
    })
    asyncio.create_task(agent.run_scan(scan["id"]))
    return scan


@router.get("/projects/{pid}/scans")
def list_scans(pid: str):
    rows = db.query("SELECT * FROM scans WHERE project_id = ? ORDER BY created_at DESC", (pid,))
    for r in rows:
        r["phases"] = json.loads(r["phases"])
        r["steps_count"] = db.query_one("SELECT COUNT(*) c FROM steps WHERE scan_id = ?", (r["id"],))["c"]
    return rows


@router.get("/scans/{sid}")
def get_scan(sid: str):
    scan = db.get("scans", sid)
    if not scan:
        raise HTTPException(404, "Escaneo no encontrado")
    scan["phases"] = json.loads(scan["phases"])
    scan["steps"] = db.query("SELECT * FROM steps WHERE scan_id = ? ORDER BY idx", (sid,))
    return scan


@router.delete("/scans/{sid}")
def delete_scan(sid: str):
    if not db.get("scans", sid):
        raise HTTPException(404, "Escaneo no encontrado")
    db.execute("DELETE FROM steps WHERE scan_id = ?", (sid,))
    db.delete("scans", sid)
    return {"ok": True}


@router.post("/scans/{sid}/analyze")
async def analyze_scan(sid: str):
    scan = db.get("scans", sid)
    if not scan:
        raise HTTPException(404, "Escaneo no encontrado")
    asyncio.create_task(agent.analyze_scan(sid))
    return {"ok": True}


@router.post("/steps/{step_id}/output")
def save_manual_output(step_id: str, body: ManualOutput):
    step = db.get("steps", step_id)
    if not step:
        raise HTTPException(404, "Paso no encontrado")
    if step["status"] == "blocked":
        raise HTTPException(400, "Este paso está bloqueado por el scope; no se puede ejecutar.")
    return db.update("steps", step_id, {
        "output": body.output[:20000], "status": "done", "exit_code": 0, "finished_at": db.now(),
    })


@router.post("/steps/{step_id}/skip")
def skip_step(step_id: str):
    step = db.get("steps", step_id)
    if not step:
        raise HTTPException(404, "Paso no encontrado")
    return db.update("steps", step_id, {"status": "skipped", "finished_at": db.now()})
