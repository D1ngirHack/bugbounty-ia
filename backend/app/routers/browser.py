import json
import re
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, Response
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


@router.post("/projects/{pid}/accounts/auto")
def auto_create_accounts(pid: str):
    """Crea automáticamente las cuentas de prueba A y B desde los ajustes del programa.

    El email se genera con la plantilla de la plataforma (p. ej. Secur0:
    [alias]@imnotahacker.com) o con el buzón de pruebas configurado en Ajustes.
    La contraseña se genera de forma segura. No sobrescribe cuentas existentes.
    """
    project = db.get("projects", pid)
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    existing = {a["name"].lower() for a in browser.accounts(pid, reveal=False)}
    created = []
    for name in ("A", "B"):
        if name.lower() in existing:
            continue
        try:
            account = browser.new_account(project, name)
            created.append(_public(account))
        except browser.InvalidAccountName:
            continue
    if not created:
        return {"ok": True, "created": 0, "accounts": [],
                "message": "Las cuentas A y B ya existen en este proyecto."}
    return {"ok": True, "created": len(created), "accounts": created,
            "message": f"Cuentas creadas: {', '.join(a['name'] for a in created)}. "
                       "El navegador autónomo las usará para registrarse en la web del programa."}


# --------------------------------------------------------------------- traffic recorder

_STATUS_CLASS = re.compile(r"^[1-5]xx$", re.I)


class TrafficEvidenceIn(BaseModel):
    finding_id: str = Field(min_length=1, max_length=64)
    title: str = Field(default="", max_length=300)


def _traffic_where(pid: str, host: str, method: str, status: str, account: str, q: str):
    where, params = ["s.project_id = ?"], [pid]
    if host:
        where.append("r.host = ?")
        params.append(host.lower())
    if method:
        where.append("r.method = ?")
        params.append(method.upper())
    if account:
        where.append("r.account = ?")
        params.append(account)
    if status:
        value = status.strip().lower()
        if _STATUS_CLASS.match(value):
            where.append("CAST(r.status AS TEXT) LIKE ?")
            params.append(value[0] + "%")
        elif value.isdigit():
            where.append("r.status = ?")
            params.append(int(value))
        else:
            raise HTTPException(400, "Filtro de estado inválido (usa 200, 4xx, 5xx…).")
    if q:
        like = f"%{q}%"
        where.append("(r.url LIKE ? OR r.host LIKE ? OR r.request_body LIKE ? OR r.body LIKE ?)")
        params.extend([like, like, like, like])
    return " AND ".join(where), params


def _traffic_facets(pid: str) -> dict:
    def distinct(column: str) -> list:
        rows = db.query(
            f"SELECT DISTINCT r.{column} AS v FROM browser_requests r "
            "JOIN browser_sessions s ON r.session_id = s.id "
            f"WHERE s.project_id = ? AND r.{column} IS NOT NULL AND r.{column} != '' ORDER BY r.{column}",
            (pid,))
        return [r["v"] for r in rows]
    return {"hosts": distinct("host"), "accounts": distinct("account"), "methods": distinct("method")}


def _traffic_row(pid: str, rid: str) -> dict:
    row = db.query_one(
        "SELECT r.* FROM browser_requests r JOIN browser_sessions s ON r.session_id = s.id "
        "WHERE r.id = ? AND s.project_id = ?", (rid, pid))
    if not row:
        raise HTTPException(404, "Petición no encontrada en el tráfico de este proyecto.")
    out = db.row_out(row)
    for key in ("request_headers", "response_headers"):
        if not isinstance(out.get(key), list):
            out[key] = []
    return out


@router.get("/projects/{pid}/traffic")
def list_traffic(pid: str, host: str = "", method: str = "", status: str = "", account: str = "",
                 q: str = "", limit: int = 100, offset: int = 0):
    """Lista las peticiones capturadas por el proxy del navegador para el proyecto."""
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    limit, offset = max(1, min(limit, 500)), max(0, offset)
    where, params = _traffic_where(pid, host, method, status, account, q)
    total = db.query_one(
        "SELECT COUNT(*) c FROM browser_requests r JOIN browser_sessions s ON r.session_id = s.id "
        f"WHERE {where}", tuple(params))["c"]
    items = db.query(
        "SELECT r.id, r.session_id, r.num, r.account, r.method, r.url, r.host, r.status, "
        "r.content_type, r.size, r.duration_ms, r.location, r.error, r.created_at, "
        "length(r.request_body) AS request_body_size, length(r.body) AS body_size "
        "FROM browser_requests r JOIN browser_sessions s ON r.session_id = s.id "
        f"WHERE {where} ORDER BY r.rowid DESC LIMIT ? OFFSET ?", (*params, limit, offset))
    return {"items": items, "total": total, "limit": limit, "offset": offset,
            "filters": _traffic_facets(pid)}


@router.get("/projects/{pid}/traffic/export")
def export_traffic(pid: str, format: str = "har"):
    """Exporta todo el tráfico capturado del proyecto como HAR 1.2 o JSON."""
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    fmt = format.strip().lower()
    if fmt not in ("har", "json"):
        raise HTTPException(400, "Formato no soportado (har o json).")
    rows = db.query(
        "SELECT r.* FROM browser_requests r JOIN browser_sessions s ON r.session_id = s.id "
        "WHERE s.project_id = ? ORDER BY r.rowid ASC LIMIT 5000", (pid,))
    entries, items = [], []
    for raw in rows:
        row = db.row_out(raw)
        req_headers = row["request_headers"] if isinstance(row.get("request_headers"), list) else []
        resp_headers = row["response_headers"] if isinstance(row.get("response_headers"), list) else []
        if fmt == "json":
            items.append({**row, "request_headers": req_headers, "response_headers": resp_headers})
            continue
        parts = urlsplit(row.get("url") or "")
        request = {
            "method": row.get("method") or "GET", "url": row.get("url") or "", "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": str(n), "value": str(v)} for n, v in req_headers],
            "queryString": [{"name": k, "value": v} for k, v in parse_qsl(parts.query, keep_blank_values=True)],
            "headersSize": -1, "bodySize": len(row.get("request_body") or ""),
        }
        if row.get("request_body"):
            request["postData"] = {"mimeType": row.get("content_type") or "application/octet-stream",
                                   "text": row["request_body"]}
        response = {
            "status": int(row.get("status") or 0), "statusText": "", "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": str(n), "value": str(v)} for n, v in resp_headers],
            "content": {"size": int(row.get("size") or 0),
                        "mimeType": row.get("content_type") or "application/octet-stream",
                        "text": row.get("body") or ""},
            "redirectURL": row.get("location") or "",
            "headersSize": -1, "bodySize": int(row.get("size") or 0),
        }
        duration = int(row.get("duration_ms") or 0)
        entries.append({
            "startedDateTime": row.get("created_at") or db.now(), "time": duration,
            "request": request, "response": response, "cache": {},
            "timings": {"send": 0, "wait": duration, "receive": 0},
            "comment": row.get("account") or "",
        })
    if fmt == "json":
        body = {"project_id": pid, "entries": items}
        name = f"traffic-{pid}.json"
    else:
        body = {"log": {"version": "1.2", "creator": {"name": "BugBounty AI", "version": "1.3"},
                        "entries": entries}}
        name = f"traffic-{pid}.har"
    return Response(json.dumps(body, ensure_ascii=False, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/projects/{pid}/traffic/{rid}")
def get_traffic(pid: str, rid: str):
    """Detalle completo de una petición capturada: cabeceras, cuerpos y tiempos."""
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    return _traffic_row(pid, rid)


@router.post("/projects/{pid}/traffic/{rid}/evidence")
def traffic_to_evidence(pid: str, rid: str, body: TrafficEvidenceIn):
    """Adjunta una petición capturada como evidencia HTTP de un hallazgo del proyecto."""
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    row = _traffic_row(pid, rid)
    finding = db.get("findings", body.finding_id)
    if not finding or finding["project_id"] != pid:
        raise HTTPException(404, "Hallazgo no encontrado en este proyecto.")
    request_headers = "\n".join(f"{n}: {v}" for n, v in row["request_headers"])
    response_headers = "\n".join(f"{n}: {v}" for n, v in row["response_headers"])
    req_text = f"{row.get('method') or 'GET'} {row.get('url') or ''} HTTP/1.1\n{request_headers}\n\n{row.get('request_body') or ''}".strip()
    resp_text = f"HTTP/1.1 {row.get('status') or 0}\n{response_headers}\n\n{row.get('body') or ''}".strip()
    title = (body.title.strip() or f"Tráfico #{row.get('num')}: {row.get('method')} {row.get('url')}")[:200]
    saved = db.insert("finding_evidence", {
        "finding_id": finding["id"], "project_id": pid, "kind": "http_exchange", "title": title,
        "method": row.get("method") or "", "url": row.get("url") or "",
        "status_code": row.get("status") or None,
        "request": req_text[:12000], "response": resp_text[:12000],
        "output": "", "source": "browser-traffic",
    })
    db.log_exploration(pid, "evidence_traffic", "http_exchange", title[:300], finding_id=finding["id"])
    return db.row_out(saved)


@router.delete("/projects/{pid}/traffic")
def clear_traffic(pid: str):
    """Vacía el tráfico capturado del proyecto (las sesiones y hallazgos no se tocan)."""
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    before = db.query_one(
        "SELECT COUNT(*) c FROM browser_requests r JOIN browser_sessions s ON r.session_id = s.id "
        "WHERE s.project_id = ?", (pid,))["c"]
    db.execute(
        "DELETE FROM browser_requests WHERE session_id IN "
        "(SELECT id FROM browser_sessions WHERE project_id = ?)", (pid,))
    return {"ok": True, "deleted": before}
