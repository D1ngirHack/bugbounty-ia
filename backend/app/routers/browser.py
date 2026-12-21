from typing import Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .. import browser, db, llm

router = APIRouter(prefix="/api", tags=["browser"])

ENDED = "La sesión del navegador ya ha terminado."


class AccountIn(BaseModel):
    name: str = Field(max_length=100)
    email: str = Field(default="", max_length=200)
    username: str = Field(default="", max_length=200)
    password: str = Field(default="", max_length=200)
    role: str = Field(default="", max_length=100)
    notes: str = Field(default="", max_length=2000)


class Choice(BaseModel):
    choice: Literal["once", "session", "no"]


class Host(BaseModel):
    host: str = Field(max_length=255)


class Control(BaseModel):
    manual: bool


def _public(account: dict) -> dict:
    return {**account, "password": llm.API_KEY_MASK if account["password"] else ""}


def _normalized(body: AccountIn) -> dict:
    return {k: v.strip() if k != "password" else v for k, v in body.model_dump().items()}


@router.get("/projects/{pid}/accounts")
def list_accounts(pid: str):
    return [_public(a) for a in browser.accounts(pid, reveal=False)]


@router.post("/projects/{pid}/accounts")
def add_account(pid: str, body: AccountIn):
    project = db.get("projects", pid)
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    data = _normalized(body)
    generated = not data["password"]
    name = data.pop("name")
    try:
        account = browser.new_account(project, name, **{k: v for k, v in data.items() if v})
    except browser.InvalidAccountName as exc:
        raise HTTPException(400, str(exc)) from exc
    return {**_public(account), "generated": generated}


@router.put("/accounts/{aid}")
def edit_account(aid: str, body: AccountIn):
    account = db.get("accounts", aid)
    if not account:
        raise HTTPException(404, "Cuenta no encontrada")
    data = _normalized(body)
    if problem := browser.name_problem(account["project_id"], data["name"], aid):
        raise HTTPException(400, problem)
    if data["password"] in ("", llm.API_KEY_MASK):
        data.pop("password")
    else:
        data["password"] = db.seal(data["password"])
    return _public(db.update("accounts", aid, data))


@router.delete("/accounts/{aid}")
def delete_account(aid: str):
    db.delete("accounts", aid)
    return {"ok": True}


_installing = {"task": None}


@router.get("/browser/status")
def browser_status():
    return browser.install_status()


@router.post("/browser/install")
async def browser_install():
    if _installing["task"] and not _installing["task"].done():
        raise HTTPException(409, "Ya se está instalando el navegador.")
    import asyncio
    _installing["task"] = asyncio.ensure_future(browser.install())
    try:
        return await _installing["task"]
    except browser.InstallError as e:
        raise HTTPException(500, str(e))


@router.get("/scans/{sid}/browser")
def get_session(sid: str):
    return browser.view(sid)


@router.post("/browser/permissions/{permission_id}")
async def answer_permission(permission_id: str, body: Choice):
    if not browser.answer(permission_id, body.choice):
        raise HTTPException(409, "Este permiso ya no está esperando: se respondió, venció o terminó la sesión.")
    return {"ok": True}


def _live(session_id: str) -> browser.Session:
    session = browser.get(session_id)
    if not session:
        raise HTTPException(409, ENDED)
    return session


@router.post("/browser/{session_id}/control")
async def control(session_id: str, body: Control):
    session = _live(session_id)
    if body.manual and not session.visible:
        raise HTTPException(400, "Este equipo no tiene pantalla gráfica: no se puede tomar el control.")
    await session.set_manual(body.manual)
    return {"ok": True}


@router.post("/browser/{session_id}/external")
async def allow_external(session_id: str, body: Host):
    if problem := await _live(session_id).allow_external(body.host):
        raise HTTPException(400, problem)
    return {"ok": True}


@router.get("/browser/{session_id}/captures/{name}")
def get_capture(session_id: str, name: str):
    row = db.get("browser_sessions", session_id)
    path = browser.CAPTURES_DIR / session_id / name
    if not row or not name.endswith(".png") or not name[:-4].isdigit() or not path.is_file():
        raise HTTPException(404, "Captura no encontrada")
    return FileResponse(str(path), media_type="image/png")
