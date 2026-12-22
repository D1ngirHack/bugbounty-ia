from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import agent, db, methodology

router = APIRouter(prefix="/api", tags=["methodology"])

HYP_STATUSES = ("open", "investigating", "confirmed", "discarded")
CATEGORIES = ("idor", "auth", "logic", "ssrf", "takeover", "race", "secrets", "info")


class HypUpdate(BaseModel):
    status: str | None = None
    priority: str | None = None
    checklist: list | None = None


class ChecklistIn(BaseModel):
    template: str
    asset: str = ""


class ChecklistUpdate(BaseModel):
    items: list


# ---------------- Attack hypotheses (AI triage) ----------------

@router.post("/projects/{pid}/triage")
async def run_triage(pid: str):
    project = db.row_out(db.get("projects", pid))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    return await agent.run_triage(project)


@router.get("/projects/{pid}/hypotheses")
def list_hypotheses(pid: str):
    rows = db.query(
        "SELECT * FROM hypotheses WHERE project_id = ? ORDER BY "
        "CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, created_at DESC", (pid,))
    return [db.row_out(r) for r in rows]


@router.put("/hypotheses/{hid}")
def update_hypothesis(hid: str, body: HypUpdate):
    hyp = db.get("hypotheses", hid)
    if not hyp:
        raise HTTPException(404, "Hipótesis no encontrada")
    data = {}
    if body.status is not None:
        if body.status not in HYP_STATUSES:
            raise HTTPException(400, "Estado inválido")
        data["status"] = body.status
    if body.priority is not None:
        if body.priority not in ("high", "medium", "low"):
            raise HTTPException(400, "Prioridad inválida")
        data["priority"] = body.priority
    if body.checklist is not None:
        data["checklist"] = body.checklist
    if not data:
        return db.row_out(hyp)
    return db.row_out(db.update("hypotheses", hid, data))


@router.delete("/hypotheses/{hid}")
def delete_hypothesis(hid: str):
    if not db.get("hypotheses", hid):
        raise HTTPException(404, "Hipótesis no encontrada")
    db.delete("hypotheses", hid)
    return {"ok": True}


@router.post("/hypotheses/{hid}/to-finding")
def hypothesis_to_finding(hid: str):
    """Convert a confirmed hypothesis into a draft finding with its checklist as PoC steps."""
    hyp = db.row_out(db.get("hypotheses", hid))
    if not hyp:
        raise HTTPException(404, "Hipótesis no encontrada")
    project = db.row_out(db.get("projects", hyp["project_id"]))
    repro = [{"title": c.get("title", ""), "detail": c.get("detail", ""), "command": c.get("command", "")}
             for c in hyp["checklist"]]
    finding = {
        "title": hyp["title"],
        "severity": "medium",
        "asset": hyp["asset"],
        "vuln_type": hyp["category"],
        "description": hyp["rationale"],
        "reproduction": repro,
        "status": "draft",
    }
    # Completa los pasos: screenshot, expected (qué esperar encontrar) y proxy de Burp.
    finding["reproduction"] = agent._enrich_reproduction(finding, finding["reproduction"])
    dup = methodology.dup_heuristic({**finding, "source": "manual"}, project)
    advice = methodology.submission_advice({**finding, **dup}, project)
    row = db.insert("findings", {**finding, **dup, **advice, "project_id": hyp["project_id"],
                                 "source": "manual"})
    db.update("hypotheses", hid, {"status": "confirmed"})
    db.log_exploration(hyp["project_id"], "hypothesis_to_finding", "confirmed",
                       hyp.get("title", ""), finding_id=row["id"], hypothesis_id=hid)
    return db.row_out(row)


# ---------------- WSTG interactive checklists ----------------

@router.get("/wstg/templates")
def wstg_templates():
    return methodology.template_list()


@router.post("/projects/{pid}/checklists")
def create_checklist(pid: str, body: ChecklistIn):
    project = db.row_out(db.get("projects", pid))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    if body.template not in methodology.WSTG_TEMPLATES:
        raise HTTPException(400, "Plantilla desconocida")
    asset = body.asset.strip()
    if not asset:
        first = project["in_scope"][0]["value"] if project["in_scope"] else ""
        asset = ("https://" + first.replace("*.", "")) if first else "https://objetivo"
    data = methodology.instantiate(body.template, asset)
    return db.row_out(db.insert("checklists", {**data, "project_id": pid}))


@router.get("/projects/{pid}/checklists")
def list_checklists(pid: str):
    rows = db.query("SELECT * FROM checklists WHERE project_id = ? ORDER BY created_at DESC", (pid,))
    return [db.row_out(r) for r in rows]


@router.put("/checklists/{cid}")
def update_checklist(cid: str, body: ChecklistUpdate):
    if not db.get("checklists", cid):
        raise HTTPException(404, "Checklist no encontrada")
    return db.row_out(db.update("checklists", cid, {"items": body.items}))


@router.delete("/checklists/{cid}")
def delete_checklist(cid: str):
    if not db.get("checklists", cid):
        raise HTTPException(404, "Checklist no encontrada")
    db.delete("checklists", cid)
    return {"ok": True}
