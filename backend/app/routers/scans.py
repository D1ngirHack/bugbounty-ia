import json

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .. import agent, browser, db, js_analysis, llm, runner

router = APIRouter(prefix="/api", tags=["scans"])

BUSY = "Este proyecto ya tiene un escaneo en marcha. Páralo o espera a que termine."


class ScanIn(BaseModel):
    objective: str = ""
    phases: list[str] = ["recon", "discovery", "scan"]


class ManualOutput(BaseModel):
    output: str = Field(max_length=5_000_000)


class IdentityIn(BaseModel):
    username: str = Field(default="", max_length=200)
    user_agent: str = Field(default="", max_length=500)
    headers: str = Field(default="", max_length=4000)


def _scan(sid: str) -> dict:
    scan = db.get("scans", sid)
    if not scan:
        raise HTTPException(404, "Escaneo no encontrado")
    return scan


def _step(step_id: str) -> dict:
    step = db.get("steps", step_id)
    if not step:
        raise HTTPException(404, "Paso no encontrado")
    return step


@router.post("/projects/{pid}/scans")
async def start_scan(pid: str, body: ScanIn):
    project = db.row_out(db.get("projects", pid))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    if not project["in_scope"]:
        raise HTTPException(400, "Define primero el scope in-scope del programa.")
    phases = [p for p in body.phases if p in ("recon", "discovery", "js", "scan", "vuln", "browser")]
    if not phases:
        raise HTTPException(400, "Selecciona al menos una fase.")
    if runner.active_scan(pid):
        raise HTTPException(409, BUSY)
    scan = db.insert("scans", {
        "project_id": pid, "objective": body.objective, "phases": phases, "status": "pending",
    })
    runner.launch(scan["id"], pid, agent.run_scan(scan["id"]))
    return scan


@router.get("/projects/{pid}/scans")
def list_scans(pid: str):
    rows = db.query("SELECT * FROM scans WHERE project_id = ? ORDER BY created_at DESC, rowid DESC", (pid,))
    for r in rows:
        r["phases"] = json.loads(r["phases"])
        r["steps_count"] = db.query_one("SELECT COUNT(*) c FROM steps WHERE scan_id = ?", (r["id"],))["c"]
    return rows


@router.get("/scans/{sid}")
def get_scan(sid: str):
    scan = _scan(sid)
    scan["phases"] = json.loads(scan["phases"])
    scan["steps"] = [db.row_out(s) for s in db.query(
        "SELECT * FROM steps WHERE scan_id = ? ORDER BY idx", (sid,))]
    return scan


@router.post("/scans/{sid}/stop")
async def stop_scan(sid: str):
    _scan(sid)
    session = browser.of_scan(sid)
    stopped = await runner.stop(sid)
    if session:
        await session.close("Escaneo parado.")
    elif not stopped:
        raise HTTPException(409, "El escaneo ya había terminado.")
    return get_scan(sid)


@router.delete("/scans/{sid}")
async def delete_scan(sid: str):
    _scan(sid)
    await runner.stop(sid)
    db.execute("DELETE FROM steps WHERE scan_id = ?", (sid,))
    browser.delete_scan_data(sid)
    db.delete("scans", sid)
    return {"ok": True}


@router.post("/scans/{sid}/analyze")
async def analyze_scan(sid: str):
    scan = _scan(sid)
    if runner.active_scan(scan["project_id"]):
        raise HTTPException(409, BUSY)
    db.update("scans", sid, {"error": ""})
    runner.launch(sid, scan["project_id"], agent.reanalyze(sid))
    return {"ok": True}


@router.post("/scans/{sid}/identity")
async def save_identity(sid: str, body: IdentityIn):
    """Save the missing participation data in Settings and carry on with the steps that need it."""
    scan = _scan(sid)
    project = db.row_out(db.get("projects", scan["project_id"]))
    platform = (project["platform"] or "").lower().strip()
    values = {k: v.strip() for k, v in body.model_dump().items() if v.strip()}
    if any(not line.isprintable() for v in values.values() for line in v.splitlines()) \
            or "\n" in values.get("username", "") + values.get("user_agent", ""):
        raise HTTPException(400, "El dato contiene caracteres que no se pueden enviar en una cabecera.")
    active = runner.active_scan(project["id"])
    if active and active != sid:
        raise HTTPException(409, BUSY)
    settings = llm.get_settings()
    rules = dict(settings.get("platform_rules") or {})
    rules[platform] = {**(rules.get(platform) or {}), **values}
    missing = llm.program_identity(project, {**settings, "platform_rules": rules})["missing"]
    if missing:
        raise HTTPException(400, "Todavía falta: " + ", ".join(m["label"] for m in missing))
    llm.save_settings({"platform_rules": rules})
    db.execute("UPDATE steps SET status = 'pending', reason = '', needs = '[]', finished_at = NULL "
               "WHERE scan_id = ? AND status = 'needs_input'", (sid,))
    if not active:
        runner.launch(sid, project["id"], agent.run_scan(sid, resume=True))
    return {"ok": True}


@router.post("/steps/{step_id}/output")
def save_manual_output(step_id: str, body: ManualOutput):
    step = _step(step_id)
    if step["status"] == "blocked":
        raise HTTPException(400, "Este paso está bloqueado por el scope; no se puede ejecutar.")
    if step["status"] in ("pending", "running"):
        raise HTTPException(409, "La app está ejecutando este paso.")
    return db.row_out(db.update("steps", step_id, {
        "output": body.output[:20000], "status": "done", "exit_code": None, "reason": "", "finished_at": db.now(),
    }))


@router.post("/steps/{step_id}/skip")
def skip_step(step_id: str):
    if _step(step_id)["status"] == "running":
        raise HTTPException(409, "La app está ejecutando este paso.")
    return db.row_out(db.update("steps", step_id, {"status": "skipped", "finished_at": db.now()}))


@router.post("/scans/{sid}/parse-js")
async def parse_js(sid: str):
    """Analiza el/los bundles JS del objetivo: endpoints, source maps, configs y secretos.

    Busca URLs .js en las salidas del escaneo y, si no hay, en la página raíz in-scope.
    Crea hipótesis de ataque (deduplicadas) a partir de lo encontrado.
    """
    scan = _scan(sid)
    project = db.row_out(db.get("projects", scan["project_id"]))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    steps = db.query("SELECT output FROM steps WHERE scan_id = ? ORDER BY idx", (sid,))
    blob = "\n".join((s.get("output") or "") for s in steps)
    js_urls = js_analysis.extract_js_urls(blob)
    if not js_urls:
        try:
            js_urls = js_analysis.discover_js_urls(project)
        except Exception:  # noqa: BLE001
            js_urls = []
    result = js_analysis.analyze(js_urls, project)
    created = 0
    existing_titles = {r["title"] for r in db.query(
        "SELECT title FROM hypotheses WHERE project_id = ?", (project["id"],))}
    for h in js_analysis.as_hypotheses(result, project):
        if h["title"] in existing_titles:
            continue
        try:
            db.insert("hypotheses", {
                "project_id": project["id"], "scan_id": sid,
                "title": h["title"], "asset": h.get("asset", ""),
                "category": h.get("category", "info"), "priority": h.get("priority", "medium"),
                "rationale": h.get("rationale", ""),
                "checklist": [dict(c, done=False) for c in (h.get("checklist") or [])],
                "source": "js",
            })
            created += 1
        except Exception:  # noqa: BLE001
            continue
    result["hypotheses_created"] = created
    return result
