from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

import re

from .. import browser, db, llm, runner, scope, scope_parser
import json

router = APIRouter(prefix="/api/projects", tags=["projects"])


class ScopeEntry(BaseModel):
    type: str = "domain"  # domain | wildcard | url | ip | cidr | other
    value: str
    note: str = ""


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    platform: str = "hackerone"
    program_url: str = ""
    description: str = ""
    report_language: str = "en"
    in_scope: list[ScopeEntry] = []
    out_scope: list[ScopeEntry] = []
    rules: str = ""
    rate_limit: int | None = Field(default=None, ge=1, le=500)  # requests per second


class ScopeCheck(BaseModel):
    target: str


class ScopeTextIn(BaseModel):
    text: str = Field(min_length=1, max_length=40000)
    platform: str = Field(default="", max_length=40)
    project_id: str = Field(default="", max_length=64)


class ApplyRequirementsIn(BaseModel):
    email: str = Field(default="", max_length=200)
    user_agent: str = Field(default="", max_length=500)
    headers: str = Field(default="", max_length=4000)
    rate_limit: int | None = Field(default=None, ge=1, le=500)


class ProjectSessionIn(BaseModel):
    cookies: dict = {}
    headers: dict = {}
    cookies_b: dict = {}
    headers_b: dict = {}


class ApprovalSettingIn(BaseModel):
    require_approval: bool = False


class AutomationSettingIn(BaseModel):
    auto_pipeline: bool = True


EMAIL_PATTERN_RE = re.compile(r"^[A-Za-z0-9._%+\-\[\]]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")
HEADER_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,60}:\s*\S.*$")


def _clean_headers_for_store(raw: str) -> str:
    lines = [ln.strip() for ln in (raw or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    lines = [ln for ln in lines if ln]
    if len(lines) > 50:
        raise HTTPException(400, "Demasiadas cabeceras para guardar (máximo 50).")
    out = []
    for ln in lines:
        if len(ln) > 500 or not ln.isprintable() or not HEADER_LINE_RE.match(ln):
            raise HTTPException(400, "Cabecera no válida: usa «Nombre: valor» en una sola línea.")
        out.append(ln)
    return "\n".join(out)


@router.post("/scope/parse")
async def parse_scope_text(body: ScopeTextIn):
    """Extract in/out-of-scope entries and participation requirements from program text."""
    result = await scope_parser.parse_scope_text(body.text)
    project = None
    if body.project_id:
        row = db.get("projects", body.project_id)
        if row:
            project = db.row_out(row)
    target = ((project or {}).get("platform") or body.platform or "otro").strip().lower() or "otro"
    result["participation"] = result.get("participation") or {}
    result["applies_to"] = target
    result["checklist"] = llm.requirements_checklist(result["participation"], target, project)
    return result


@router.get("/{pid}/requirements")
def get_project_requirements(pid: str):
    """Requisitos de participación detectados en el texto guardado del proyecto + estado."""
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    project = db.row_out(row)
    text = "\n".join(x for x in (project.get("description"), project.get("rules")) if x)
    participation = scope_parser.extract_participation(text)
    target = (project.get("platform") or "otro").strip().lower() or "otro"
    return {
        "participation": participation,
        "platform": scope_parser.detect_platform(
            text + "\n" + (project.get("program_url") or "")),
        "applies_to": target,
        "checklist": llm.requirements_checklist(participation, target, project),
    }


@router.post("/{pid}/requirements/apply")
def apply_project_requirements(pid: str, body: ApplyRequirementsIn):
    """Guarda los requisitos detectados en las reglas de la plataforma y el rate limit."""
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    project = db.row_out(row)
    updates = {}
    email = (body.email or "").strip()
    if email:
        if not EMAIL_PATTERN_RE.match(email):
            raise HTTPException(400, "Email/alias no válido. Ejemplo: [alias]@imnotahacker.com")
        updates["email"] = email
    user_agent = (body.user_agent or "").strip()
    if user_agent:
        if "\n" in user_agent or "\r" in user_agent or not user_agent.isprintable():
            raise HTTPException(400, "El User-Agent no puede tener saltos de línea ni caracteres raros.")
        updates["user_agent"] = user_agent
    headers = _clean_headers_for_store(body.headers)
    if headers:
        updates["headers"] = headers
    if not updates and body.rate_limit is None:
        raise HTTPException(400, "No hay requisitos detectados para aplicar.")

    target = (project.get("platform") or "otro").strip().lower() or "otro"
    if updates:
        settings = llm.get_settings()
        rules = dict(settings.get("platform_rules") or {})
        merged_rules = dict(rules.get(target) or {})
        merged_rules.update(updates)
        rules[target] = merged_rules
        llm.save_settings({"platform_rules": rules})

    if body.rate_limit is not None:
        db.update("projects", pid, {"rate_limit": body.rate_limit})
        project = db.row_out(db.get("projects", pid))

    text = "\n".join(x for x in (project.get("description"), project.get("rules")) if x)
    participation = scope_parser.extract_participation(text)
    participation.update(updates)
    if body.rate_limit is not None:
        participation["rate_limit"] = body.rate_limit
    return {
        "ok": True,
        "platform": target,
        "saved": sorted(updates),
        "project": project,
        "participation": participation,
        "checklist": llm.requirements_checklist(participation, target, project),
    }


def pending_tasks(pid: str) -> int:
    """Things waiting for the person in the project's latest scan."""
    return db.query_one(
        "SELECT COUNT(*) c FROM steps WHERE status IN ('manual', 'needs_input') AND scan_id = "
        "(SELECT id FROM scans WHERE project_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1)", (pid,))["c"]


def _first_row(pid: str, table: str, id_col: str = "id") -> str | None:
    """Devuelve el ID de la primera fila de una tabla para un proyecto, o None."""
    r = db.query_one(
        f"SELECT {id_col} FROM {table} WHERE project_id = ? ORDER BY created_at ASC LIMIT 1", (pid,))
    return r[id_col] if r else None


def _first_finding(pid: str) -> dict | None:
    """Devuelve el primer hallazgo completo para un proyecto, o None."""
    r = db.query_one(
        "SELECT id, title, severity, vuln_type, asset, cvss, status FROM findings WHERE project_id = ? "
        "ORDER BY created_at ASC LIMIT 1", (pid,))
    return dict(r) if r else None


@router.get("")
def list_projects():
    rows = db.query("SELECT * FROM projects ORDER BY created_at DESC")
    out = []
    for r in rows:
        p = db.row_out(r)
        p["findings_count"] = db.query_one(
            "SELECT COUNT(*) c FROM findings WHERE project_id = ?", (p["id"],))["c"]
        p["scans_count"] = db.query_one(
            "SELECT COUNT(*) c FROM scans WHERE project_id = ?", (p["id"],))["c"]
        p["tasks_count"] = pending_tasks(p["id"])
        p["hyps_count"] = db.query_one(
        "SELECT COUNT(*) c FROM hypotheses WHERE project_id = ?", (p["id"],))["c"]
        p["checklists_count"] = db.query_one(
        "SELECT COUNT(*) c FROM checklists WHERE project_id = ?", (p["id"],))["c"]
        p["first_hyp_id"] = _first_row(p["id"], "hypotheses")
        p["first_checklist_id"] = _first_row(p["id"], "checklists")
        p["first_finding_id"] = _first_row(p["id"], "findings")
        p["first_finding"] = _first_finding(p["id"])
        out.append(p)
    return out


@router.post("")
def create_project(body: ProjectIn):
    row = db.insert("projects", {**body.model_dump(), "rate_limit": body.rate_limit or 10})
    # Create a tidy per-project workspace on disk (Proyectos/<name>/evidencias|reportes).
    db.ensure_project_dirs(body.name)
    return db.row_out(row)


@router.get("/{pid}")
def get_project(pid: str):
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    p = db.row_out(row)
    p["findings_count"] = db.query_one(
        "SELECT COUNT(*) c FROM findings WHERE project_id = ?", (pid,))["c"]
    p["scans_count"] = db.query_one("SELECT COUNT(*) c FROM scans WHERE project_id = ?", (pid,))["c"]
    p["tasks_count"] = pending_tasks(pid)
    p["hyps_count"] = db.query_one(
        "SELECT COUNT(*) c FROM hypotheses WHERE project_id = ?", (pid,))["c"]
    p["checklists_count"] = db.query_one(
        "SELECT COUNT(*) c FROM checklists WHERE project_id = ?", (pid,))["c"]
    p["first_hyp_id"] = _first_row(pid, "hypotheses")
    p["first_checklist_id"] = _first_row(pid, "checklists")
    p["first_finding_id"] = _first_row(pid, "findings")
    p["first_finding"] = _first_finding(pid)
    p["scope_warnings"] = scope.scope_warnings(p)
    return p


@router.put("/{pid}")
def update_project(pid: str, body: ProjectIn):
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    # Ensure the workspace exists for the current name (handles renames too).
    db.ensure_project_dirs(body.name)
    data = body.model_dump()
    if data["rate_limit"] is None:
        data.pop("rate_limit")
    return db.row_out(db.update("projects", pid, data))


@router.delete("/{pid}")
async def delete_project(pid: str):
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    if active := runner.active_scan(pid):
        await runner.stop(active)
    for scan in db.query("SELECT id FROM scans WHERE project_id = ?", (pid,)):
        db.execute("DELETE FROM steps WHERE scan_id = ?", (scan["id"],))
        browser.delete_scan_data(scan["id"])
    db.execute("DELETE FROM accounts WHERE project_id = ?", (pid,))
    db.execute("DELETE FROM scans WHERE project_id = ?", (pid,))
    for f in db.query("SELECT id FROM findings WHERE project_id = ?", (pid,)):
        for path in db.SCREENSHOTS_DIR.glob(f"{f['id']}-*"):
            try:
                path.unlink()
            except OSError:
                pass
    db.execute("DELETE FROM findings WHERE project_id = ?", (pid,))
    db.execute("DELETE FROM hypotheses WHERE project_id = ?", (pid,))
    db.execute("DELETE FROM checklists WHERE project_id = ?", (pid,))
    db.execute("DELETE FROM project_sessions WHERE project_id = ?", (pid,))
    db.execute("DELETE FROM finding_evidence WHERE project_id = ?", (pid,))
    db.execute("DELETE FROM exploration_log WHERE project_id = ?", (pid,))
    db.execute("DELETE FROM approval_log WHERE project_id = ?", (pid,))
    db.delete("projects", pid)
    return {"ok": True}


@router.post("/{pid}/scope/check")
def check_scope(pid: str, body: ScopeCheck):
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    p = db.row_out(row)
    return scope.check_target(body.target, p["in_scope"], p["out_scope"])


# ---------------- Project session (cookies / headers) ----------------

@router.get("/{pid}/session")
def get_project_session(pid: str):
    """Devuelve cookies y headers de las cuentas A (atacante) y B (víctima)."""
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    sess = db.query_one(
        "SELECT * FROM project_sessions WHERE project_id = ?", (pid,))
    if not sess:
        return {"cookies": {}, "headers": {}, "cookies_b": {}, "headers_b": {}}
    cols = set(sess.keys())
    get = lambda k: json.loads(sess[k] or "{}") if k in cols and sess[k] else {}
    return {"cookies": get("cookies"), "headers": get("headers"),
            "cookies_b": get("cookies_b"), "headers_b": get("headers_b")}


@router.post("/{pid}/session")
def set_project_session(pid: str, body: ProjectSessionIn):
    """Guarda cookies y headers de las cuentas A y B (sesión persistente / IDOR)."""
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    now_ts = db.now()
    existing = db.query_one(
        "SELECT id FROM project_sessions WHERE project_id = ?", (pid,))
    data = {
        "cookies": body.cookies or {},
        "headers": body.headers or {},
        "cookies_b": body.cookies_b or {},
        "headers_b": body.headers_b or {},
    }
    if existing:
        db.update("project_sessions", existing["id"], {**data, "updated_at": now_ts})
    else:
        db.insert("project_sessions", {
            "id": db.new_id(),
            "project_id": pid,
            "name": row.get("name", ""),
            **data,
            "created_at": now_ts,
            "updated_at": now_ts,
        })
    return {"ok": True, "cookies": body.cookies, "headers": body.headers,
            "cookies_b": body.cookies_b, "headers_b": body.headers_b}


@router.get("/{pid}/approval-setting")
def get_approval_setting(pid: str):
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    p = db.row_out(row)
    return {"require_approval": bool(p.get("require_approval"))}


@router.post("/{pid}/approval-setting")
def set_approval_setting(pid: str, body: ApprovalSettingIn):
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    db.update("projects", pid, {"require_approval": 1 if body.require_approval else 0})
    return {"ok": True, "require_approval": bool(body.require_approval)}


@router.get("/{pid}/automation-setting")
def get_automation_setting(pid: str):
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    p = db.row_out(row)
    return {"auto_pipeline": bool(p.get("auto_pipeline", 1))}


@router.post("/{pid}/automation-setting")
def set_automation_setting(pid: str, body: AutomationSettingIn):
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    db.update("projects", pid, {"auto_pipeline": 1 if body.auto_pipeline else 0})
    return {"ok": True, "auto_pipeline": bool(body.auto_pipeline)}


@router.post("/{pid}/session/from-browser")
def session_from_browser(pid: str):
    """Copia las cookies capturadas por el navegador autónomo a las sesiones A/B del proyecto."""
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    result = browser.export_project_sessions(pid)
    if not result.get("ok"):
        raise HTTPException(400, result.get("reason", "No hay cookies que exportar."))
    return result
