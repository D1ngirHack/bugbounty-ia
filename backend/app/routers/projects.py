from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .. import browser, db, runner, scope, scope_parser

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


@router.post("/scope/parse")
async def parse_scope_text(body: ScopeTextIn):
    """Extract in/out-of-scope entries from pasted program scope text (AI or heuristic)."""
    return await scope_parser.parse_scope_text(body.text)


def pending_tasks(pid: str) -> int:
    """Things waiting for the person in the project's latest scan."""
    return db.query_one(
        "SELECT COUNT(*) c FROM steps WHERE status IN ('manual', 'needs_input') AND scan_id = "
        "(SELECT id FROM scans WHERE project_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1)", (pid,))["c"]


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
    db.delete("projects", pid)
    return {"ok": True}


@router.post("/{pid}/scope/check")
def check_scope(pid: str, body: ScopeCheck):
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    p = db.row_out(row)
    return scope.check_target(body.target, p["in_scope"], p["out_scope"])
