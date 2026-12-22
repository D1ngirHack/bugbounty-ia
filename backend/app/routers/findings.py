import io
import json
import re

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from PIL import Image
from pydantic import BaseModel, Field

from .. import agent, cvss, db, methodology, notify, scope

router = APIRouter(prefix="/api", tags=["findings"])

SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("draft", "verified", "reported", "accepted", "rejected", "duplicate", "informative")
MAX_SCREENSHOTS = 12
MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024
IMAGE_FORMATS = {"PNG": ".png", "JPEG": ".jpg", "WEBP": ".webp"}
SCREENSHOT_FILE_RE = re.compile(r"^[a-f0-9]{12}-[a-f0-9]{12}\.(?:png|jpg|webp)$")
MIME_BY_EXT = {".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp"}


class FindingIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    severity: str = "info"
    cvss: float | None = None
    cvss_vector: str = ""
    cwe: str = ""
    asset: str = ""
    vuln_type: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    reproduction: list = []
    guide: str = ""
    evidence: str = ""
    status: str = "draft"


class CvssIn(BaseModel):
    vector: str
    language: str = "es"


class ScreenshotPatch(BaseModel):
    caption: str | None = None
    step: int | None = None


class EvidenceIn(BaseModel):
    kind: str = "http_exchange"  # http_exchange | command | note
    title: str = ""
    method: str = ""
    url: str = ""
    status_code: int | None = None
    request: str = ""
    response: str = ""
    output: str = ""
    source: str = "manual"


class ApprovalDecision(BaseModel):
    decision: str = "approved"  # approved | rejected
    decided_by: str = "operator"


class BurpImportIn(BaseModel):
    index: int | None = None
    entry: dict | None = None


def _save_evidence(fid: str, project_id: str, data: dict) -> dict:
    row = db.insert("finding_evidence", {"finding_id": fid, "project_id": project_id, **data})
    return db.row_out(row)


def _evidence_from_analysis(finding: dict, result: dict, source: str = "verify"):
    """Convierte el resultado de verify/retest en una evidencia de tráfico/comando."""
    if not finding:
        return None
    out = (result.get("salida_cruda") or "").strip()
    cmd = (result.get("comando_ejecutado") or "").strip()
    if not cmd and not out:
        return None
    status_code = None
    m = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", out)
    if m:
        status_code = int(m.group(1))
    url = ""
    mu = re.search(r"https?://[^\s'\"]+", cmd)
    if mu:
        url = mu.group(0)
    method = ""
    mm = re.search(r"curl\s+.*?-X\s+([A-Z]+)", cmd)
    method = mm.group(1) if mm else ("GET" if "curl" in cmd else "")
    is_http = bool(re.search(r"HTTP/\d", out)) or ("curl" in cmd and status_code is not None)
    kind = "http_exchange" if is_http else "command"
    rec = {
        "kind": kind,
        "title": f"{result.get('verdict', 'resultado')} · {source}",
        "method": method if kind == "http_exchange" else "",
        "url": url if kind == "http_exchange" else "",
        "status_code": status_code if kind == "http_exchange" else None,
        "request": cmd,
        "response": out[:12000] if kind == "http_exchange" else "",
        "output": out[:12000] if kind == "command" else "",
        "source": source,
    }
    try:
        return _save_evidence(finding["id"], finding["project_id"], rec)
    except Exception:  # noqa: BLE001
        return None


def _approval_check(finding: dict, action: str, detail: str, approval_id: str | None = None):
    """Gate de aprobación humana si el proyecto lo requiere.

    Devuelve un dict de aprobación pendiente (para responder requires_approval)
    o None si no se requiere aprobación / ya está aprobada.
    """
    if not finding.get("project_id"):
        return None
    proj_row = db.get("projects", finding["project_id"])
    if not proj_row:
        return None
    project = db.row_out(proj_row)
    if not project.get("require_approval"):
        return None
    if approval_id:
        a = db.get("approval_log", approval_id)
        if a and a["project_id"] == finding["project_id"] and a["finding_id"] == finding["id"] \
                and a["status"] == "approved":
            return None
        raise HTTPException(403, "La aprobación no es válida, no pertenece a este hallazgo o no está aprobada.")
    a = db.insert("approval_log", {
        "project_id": finding["project_id"], "finding_id": finding["id"],
        "action": action, "detail": (detail or "")[:500], "status": "pending",
    })
    db.log_exploration(finding["project_id"], "approval_requested", "pending",
                       detail[:300], finding_id=finding["id"])
    try:
        notify.send_event("approval_requested", f"Aprobación requerida ({action})",
                          detail[:500], finding["project_id"])
    except Exception:  # noqa: BLE001
        pass
    return db.row_out(a)


def _apply_cvss(data: dict) -> dict:
    """If a CVSS v3.1 vector is given, validate it and derive score + canonical vector."""
    vector = (data.get("cvss_vector") or "").strip()
    if vector:
        result = cvss.calculate(vector)
        if not result["valid"]:
            raise HTTPException(400, f"Vector CVSS inválido: {result['error']}")
        data["cvss_vector"] = result["vector"]
        data["cvss"] = result["score"]
    return data


def _cleanup_finding_files(fid: str):
    for path in db.SCREENSHOTS_DIR.glob(f"{fid}-*"):
        try:
            path.unlink()
        except OSError:
            pass


@router.post("/cvss")
def calculate_cvss(body: CvssIn):
    """CVSS v3.1 base-score calculator (used by UI and tests)."""
    lang = body.language if body.language in ("es", "en") else "es"
    return cvss.calculate(body.vector, lang)


@router.get("/projects/{pid}/findings")
def list_findings(pid: str):
    rows = db.query("SELECT * FROM findings WHERE project_id = ? ORDER BY "
                    "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                    "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, created_at DESC", (pid,))
    return [db.row_out(r) for r in rows]


@router.post("/projects/{pid}/findings")
def create_finding(pid: str, body: FindingIn):
    project = db.row_out(db.get("projects", pid))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    data = _apply_cvss(body.model_dump())
    if data["severity"] not in SEVERITIES:
        raise HTTPException(400, "Severidad inválida")
    if data["status"] not in STATUSES:
        raise HTTPException(400, "Estado inválido")
    dup = methodology.dup_heuristic({**data, "source": "manual"}, project)
    advice = methodology.submission_advice({**data, **dup}, project)
    row = db.insert("findings", {
        **data, **dup, **advice, "screenshots": [], "project_id": pid, "source": "manual",
    })
    db.log_exploration(pid, "finding_created", "draft", data.get("title", ""), finding_id=row["id"])
    try:
        notify.send_event("finding_created", data.get("title", ""),
                          f"{data.get('severity', '')} · {data.get('asset', '')}", pid)
    except Exception:  # noqa: BLE001
        pass
    return db.row_out(row)


@router.get("/findings/{fid}")
def get_finding(fid: str):
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    return db.row_out(row)


@router.put("/findings/{fid}")
def update_finding(fid: str, body: FindingIn):
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    data = _apply_cvss(body.model_dump())
    if data["severity"] not in SEVERITIES or data["status"] not in STATUSES:
        raise HTTPException(400, "Severidad o estado inválido")
    finding = db.row_out(row)
    project = db.row_out(db.get("projects", finding["project_id"]))
    if project:
        merged = {**finding, **data}
        data.update(methodology.submission_advice(merged, project))
    return db.row_out(db.update("findings", fid, data))


@router.delete("/findings/{fid}")
def delete_finding(fid: str):
    if not db.get("findings", fid):
        raise HTTPException(404, "Hallazgo no encontrado")
    db.delete("findings", fid)
    _cleanup_finding_files(fid)
    return {"ok": True}


@router.post("/findings/{fid}/guide")
async def regenerate_guide(fid: str):
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    result = await agent.generate_guide(db.row_out(row))
    if isinstance(result, dict) and result.get("error"):
        raise HTTPException(400, result["error"])
    return result


@router.post("/findings/{fid}/dup-check")
async def dup_check(fid: str):
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    project = db.row_out(db.get("projects", finding["project_id"]))
    return await agent.evaluate_dup(finding, project)


@router.post("/findings/{fid}/submit-check")
async def submit_check(fid: str):
    """Re-evaluate whether the finding is worth submitting and its estimated payout."""
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    project = db.row_out(db.get("projects", finding["project_id"]))
    if not project:
        raise HTTPException(404, "Proyecto no encontrado")
    return await agent.evaluate_submission(finding, project)


@router.post("/findings/{fid}/verify")
async def verify_finding(fid: str, body: dict):
    """Verifica automáticamente un paso de reproducción.

    Body: { step_index?: int, command?: str, output?: str }
    - Si se pasa `output`, la analiza sin ejecutar nada.
    - Si se pasa `command` (y no output), ejecuta el comando curl de forma segura
      y analiza la salida resultante.
    - Si no hay ni comando ni output, devuelve 'inconcluso'.
    Devuelve verdict, explicacion, confirma_vulnerabilidad, por_que, siguiente_paso,
    consejos, capturas_sugeridas, comando_ejecutado y salida_cruda (si se ejecutó).
    """
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    project = db.row_out(db.get("projects", finding["project_id"])) if finding.get("project_id") else None
    step_index = body.get("step_index")
    command = body.get("command")
    output = body.get("output")
    detail = f"verify paso {step_index}: {(command or '')[:200]}"
    gate = _approval_check(finding, "verify", detail, body.get("approval_id"))
    if gate:
        return {"requires_approval": True, "approval": gate}
    result = await agent.verify_reproduction_step(finding, project, step_index, command, output)
    evidence = _evidence_from_analysis(finding, result, source="verify")
    if evidence:
        db.log_exploration(finding["project_id"], "verify", result.get("verdict", ""),
                           (result.get("explicacion") or "")[:300], finding_id=fid)
    result["evidence"] = evidence
    return result


@router.get("/findings/{fid}/evidence")
def list_evidence(fid: str):
    """Evidencias de tráfico/comando guardadas para un hallazgo (más recientes primero)."""
    if not db.get("findings", fid):
        raise HTTPException(404, "Hallazgo no encontrado")
    rows = db.query("SELECT * FROM finding_evidence WHERE finding_id = ? ORDER BY created_at DESC, rowid DESC", (fid,))
    return [db.row_out(r) for r in rows]


@router.post("/findings/{fid}/evidence")
def add_evidence(fid: str, body: EvidenceIn):
    """Adjunta manualmente una evidencia (petición/respuesta HTTP, comando o nota)."""
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    data = body.model_dump()
    data["kind"] = data["kind"] if data["kind"] in ("http_exchange", "command", "note") else "http_exchange"
    saved = _save_evidence(fid, finding["project_id"], data)
    db.log_exploration(finding["project_id"], "evidence_added", data["kind"],
                       (data.get("title") or data.get("url") or "")[:300], finding_id=fid)
    return saved


@router.delete("/findings/{fid}/evidence/{eid}")
def delete_evidence(fid: str, eid: str):
    if not db.get("findings", fid):
        raise HTTPException(404, "Hallazgo no encontrado")
    row = db.get("finding_evidence", eid)
    if not row or row["finding_id"] != fid:
        raise HTTPException(404, "Evidencia no encontrada")
    db.delete("finding_evidence", eid)
    return {"ok": True}


@router.post("/findings/{fid}/retest")
async def retest_finding(fid: str, body: dict):
    """Repite la verificación (retest) de un paso, guarda evidencia y actualiza el último veredicto."""
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    project = db.row_out(db.get("projects", finding["project_id"])) if finding.get("project_id") else None
    step_index = body.get("step_index")
    detail = f"retest paso {step_index}: {(body.get('command') or '')[:200]}"
    gate = _approval_check(finding, "retest", detail, body.get("approval_id"))
    if gate:
        return {"requires_approval": True, "approval": gate}
    result = await agent.verify_reproduction_step(
        finding, project, step_index, body.get("command"), body.get("output"))
    evidence = _evidence_from_analysis(finding, result, source="retest")
    count = int(finding.get("retest_count") or 0) + 1
    verdict = result.get("verdict") or ""
    updated = db.update("findings", fid, {
        "last_retest_at": db.now(), "last_retest_verdict": verdict, "retest_count": count,
    })
    db.log_exploration(finding["project_id"], "retest", verdict,
                       (result.get("explicacion") or "")[:300], finding_id=fid)
    result["evidence"] = evidence
    return {"retest": result, "evidence": evidence, "finding": db.row_out(updated)}


@router.post("/approvals/{aid}/decide")
def decide_approval(aid: str, body: ApprovalDecision):
    """Aprueba o rechaza una ejecución sensible (gate de aprobación humana)."""
    a = db.get("approval_log", aid)
    if not a:
        raise HTTPException(404, "Aprobación no encontrada")
    if body.decision not in ("approved", "rejected"):
        raise HTTPException(400, "Decisión inválida (approved|rejected)")
    if a["status"] != "pending":
        raise HTTPException(409, "La aprobación ya fue decidida")
    updated = db.update("approval_log", aid, {
        "status": body.decision, "decided_by": (body.decided_by or "operator")[:60],
        "decided_at": db.now(),
    })
    db.log_exploration(a["project_id"], "approval", body.decision,
                       a.get("detail", "")[:300], finding_id=a.get("finding_id", ""))
    return db.row_out(updated)


@router.get("/projects/{pid}/approvals")
def list_approvals(pid: str):
    if not db.get("projects", pid):
        raise HTTPException(404, "Proyecto no encontrado")
    rows = db.query("SELECT * FROM approval_log WHERE project_id = ? ORDER BY created_at DESC, rowid DESC", (pid,))
    return [db.row_out(r) for r in rows]


def _pick(entry: dict, keys: tuple):
    for k in keys:
        v = entry.get(k)
        if v:
            return v
    return ""


@router.post("/findings/{fid}/evidence/from-burp")
async def import_burp_evidence(fid: str, body: BurpImportIn):
    """Importa una entrada del historial de Burp Suite (MCP) como evidencia HTTP."""
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    entry = body.entry
    if entry is None:
        history = await agent.burp_mcp_send_history()
        if not history:
            raise HTTPException(400, "Servidor MCP de Burp no disponible o historial vacío.")
        idx = body.index if body.index is not None else 0
        if idx < 0 or idx >= len(history):
            raise HTTPException(400, "Índice de historial fuera de rango.")
        entry = history[idx]
    if not isinstance(entry, dict):
        raise HTTPException(400, "Entrada de Burp inválida.")
    method = str(_pick(entry, ("method", "http_method", "request_method")) or "")
    url = str(_pick(entry, ("url", "request_url", "path", "request_uri")) or "")
    status_raw = entry.get("status") or entry.get("status_code") or entry.get("response_status")
    try:
        status_code = int(status_raw) if status_raw is not None and str(status_raw).strip() != "" else None
    except (TypeError, ValueError):
        status_code = None
    req = _pick(entry, ("request", "request_raw", "raw_request", "request_text"))
    resp = _pick(entry, ("response", "response_raw", "raw_response", "response_text"))
    if isinstance(req, (dict, list)):
        req = json.dumps(req, ensure_ascii=False)
    if isinstance(resp, (dict, list)):
        resp = json.dumps(resp, ensure_ascii=False)
    if not req:
        req = json.dumps(entry, ensure_ascii=False)[:8000]
    data = {
        "kind": "http_exchange",
        "title": f"Burp: {method} {url}".strip()[:200] or "Burp MCP",
        "method": method, "url": url, "status_code": status_code,
        "request": str(req or "")[:12000], "response": str(resp or "")[:12000],
        "output": "", "source": "burp-mcp",
    }
    saved = _save_evidence(fid, finding["project_id"], data)
    db.log_exploration(finding["project_id"], "evidence_burp", "http_exchange",
                       data["title"][:300], finding_id=fid)
    return saved


@router.post("/findings/{fid}/evidence/from-har")
async def import_har_evidence(fid: str, file: UploadFile = File(...)):
    """Importa evidencias HTTP desde un fichero HAR (Burp > Export > HAR)."""
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    raw = await file.read(10 * 1024 * 1024 + 1)
    if len(raw) > 10 * 1024 * 1024:
        raise HTTPException(413, "El HAR supera 10 MB.")
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        raise HTTPException(400, "El fichero no es un JSON HAR válido.")
    entries = (((data or {}).get("log") or {}).get("entries")) or []
    if not isinstance(entries, list):
        raise HTTPException(400, "HAR sin lista log.entries.")
    project = db.row_out(db.get("projects", finding["project_id"])) if finding.get("project_id") else {}
    has_network_scope = any((e.get("type") or "").lower() in scope.NETWORK_TYPES
                            for e in (project.get("in_scope") or []))
    imported, skipped = 0, 0
    saved = []
    for entry in entries[:150]:
        try:
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            url = str(req.get("url") or "")
            if not url:
                skipped += 1
                continue
            if has_network_scope and not scope.is_in_scope(url, project):
                skipped += 1
                continue
            method = str(req.get("method") or "GET")
            http_v = str(req.get("httpVersion") or "1.1")
            req_headers = "\n".join(f"{h.get('name')}: {h.get('value')}" for h in (req.get("headers") or []))
            post_text = ((req.get("postData") or {}).get("text") or "")
            req_text = f"{method} {url} HTTP/{http_v}\n{req_headers}\n\n{post_text}".strip()
            status = resp.get("status")
            try:
                status_code = int(status) if status is not None else None
            except (TypeError, ValueError):
                status_code = None
            resp_headers = "\n".join(f"{h.get('name')}: {h.get('value')}" for h in (resp.get("headers") or []))
            content = ((resp.get("content") or {}).get("text") or "")
            resp_text = f"HTTP/{http_v} {status or ''} {resp.get('statusText') or ''}\n{resp_headers}\n\n{content}".strip()
            rec = {
                "kind": "http_exchange",
                "title": f"HAR: {method} {url}"[:200],
                "method": method, "url": url, "status_code": status_code,
                "request": req_text[:12000], "response": resp_text[:12000],
                "output": "", "source": "har",
            }
            saved.append(_save_evidence(fid, finding["project_id"], rec))
            imported += 1
        except Exception:  # noqa: BLE001
            skipped += 1
            continue
    if imported:
        db.log_exploration(finding["project_id"], "evidence_har", "http_exchange",
                           f"{imported} entradas desde HAR", finding_id=fid)
    return {"imported": imported, "skipped": skipped, "evidence": saved[:50]}


@router.get("/findings/{fid}/evidence/export")
def export_har_evidence(fid: str, format: str = "har"):
    """Exporta las evidencias HTTP del hallazgo como HAR 1.2."""
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    if format.lower() != "har":
        raise HTTPException(400, "Formato no soportado (har)")
    evs = db.query("SELECT * FROM finding_evidence WHERE finding_id = ? ORDER BY created_at ASC", (fid,))
    entries = []
    for ev in evs:
        ev = db.row_out(ev)
        if ev.get("kind") != "http_exchange":
            continue
        req = {
            "method": ev.get("method") or "GET", "url": ev.get("url") or "",
            "httpVersion": "HTTP/1.1", "cookies": [], "headers": [],
            "queryString": [], "headersSize": -1, "bodySize": -1,
        }
        if ev.get("request"):
            req["postData"] = {"mimeType": "text/plain", "text": ev["request"]}
        resp = {
            "status": ev.get("status_code") or 0, "statusText": "", "httpVersion": "HTTP/1.1",
            "cookies": [], "headers": [],
            "content": {"size": len(ev.get("response") or ""), "mimeType": "text/plain",
                        "text": ev.get("response") or ""},
            "redirectURL": "", "headersSize": -1, "bodySize": -1,
        }
        entries.append({
            "startedDateTime": ev.get("created_at") or db.now(), "time": 0,
            "request": req, "response": resp, "cache": {},
            "timings": {"send": 0, "wait": 0, "receive": 0},
        })
    har = {"log": {"version": "1.2",
                   "creator": {"name": "BugBounty AI", "version": "1.3"},
                   "entries": entries}}
    return Response(json.dumps(har, ensure_ascii=False, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="finding-{fid}-evidence.har"'})


@router.post("/findings/{fid}/analyze-output")
async def analyze_output(fid: str, body: dict):
    """Analiza la salida pegada por el usuario para un paso de reproducción.

    Body: { step_index?: int, command?: str, output: str }
    Devuelve verdict, explicacion, confirma_vulnerabilidad, por_que, siguiente_paso,
    consejos y capturas_sugeridas.
    """
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    project = db.row_out(db.get("projects", finding["project_id"])) if finding.get("project_id") else None
    step_index = body.get("step_index")
    reproduction = finding.get("reproduction") or []
    step = reproduction[int(step_index)] if (isinstance(step_index, int) and 0 <= step_index < len(reproduction)) else {}
    step = dict(step)
    if body.get("command"):
        step["command"] = body["command"]
    result = await agent.analyze_reproduction_output(finding, project, step, body.get("output", ""))
    return result


# ---------------- Burp Suite MCP (opcional) ----------------

@router.get("/burp-mcp/status")
async def burp_mcp_status():
    """Comprueba si hay un servidor MCP de Burp Suite disponible en localhost."""
    available = await agent.burp_mcp_available()
    return {"available": available, "url": agent.BURP_MCP_DEFAULT_URL}


@router.post("/burp-mcp/history")
async def burp_mcp_history():
    """Obtiene el historial de peticiones de Burp Suite vía MCP (si está disponible)."""
    history = await agent.burp_mcp_send_history()
    if history is None:
        return {"available": False, "error": "Servidor MCP de Burp no disponible en "
                                            f"{agent.BURP_MCP_DEFAULT_URL}"}
    return {"available": True, "count": len(history), "history": history}


# ---------------- Visual evidence (screenshots) ----------------

@router.post("/findings/{fid}/screenshots")
async def upload_screenshot(fid: str, file: UploadFile = File(...), caption: str = Form(""),
                            step: int | None = Form(None)):
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    shots = finding.get("screenshots") or []
    if len(shots) >= MAX_SCREENSHOTS:
        raise HTTPException(400, f"Máximo {MAX_SCREENSHOTS} capturas por hallazgo.")
    data = await file.read(MAX_SCREENSHOT_BYTES + 1)
    if not data:
        raise HTTPException(400, "El archivo está vacío.")
    if len(data) > MAX_SCREENSHOT_BYTES:
        raise HTTPException(413, "La captura supera el límite de 10 MB.")
    try:
        probe = Image.open(io.BytesIO(data))
        probe.verify()
        img = Image.open(io.BytesIO(data))
        fmt, (width, height) = (img.format or "").upper(), img.size
    except Exception:  # noqa: BLE001
        raise HTTPException(400, "El archivo no es una imagen válida (PNG, JPG o WEBP).")
    ext = IMAGE_FORMATS.get(fmt)
    if not ext:
        raise HTTPException(400, "Formato no soportado. Usa PNG, JPG o WEBP.")
    sid = db.new_id()
    filename = f"{fid}-{sid}{ext}"
    (db.SCREENSHOTS_DIR / filename).write_bytes(data)
    # Also keep a copy in the tidy per-project workspace (Proyectos/<name>/evidencias).
    project = db.row_out(db.get("projects", finding["project_id"])) if finding.get("project_id") else None
    if project:
        dirs = db.ensure_project_dirs(project["name"])
        if dirs.get("evidencias"):
            safe_cap = db.safe_dirname(caption or "")[:60].replace(" ", "_")
            nice = f"{finding.get('title','hallazgo')}"[:40]
            nice = db.safe_dirname(nice).replace(" ", "_")
            out_name = f"{nice}-{sid}{('-' + safe_cap) if safe_cap and safe_cap != 'proyecto' else ''}{ext}"
            try:
                (dirs["evidencias"] / out_name).write_bytes(data)
            except OSError:
                pass
    entry = {
        "id": sid,
        "filename": filename,
        "url": f"/api/screenshots/{filename}",
        "caption": (caption or "").strip()[:300],
        "step": step if (step is not None and step >= 1) else None,
        "width": width,
        "height": height,
        "size": len(data),
        "created_at": db.now(),
    }
    shots.append(entry)
    db.update("findings", fid, {"screenshots": shots})
    return db.row_out(db.get("findings", fid))


@router.put("/findings/{fid}/screenshots/{sid}")
def update_screenshot(fid: str, sid: str, body: ScreenshotPatch):
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    shots = finding.get("screenshots") or []
    shot = next((s for s in shots if s.get("id") == sid), None)
    if not shot:
        raise HTTPException(404, "Captura no encontrada")
    if "caption" in body.model_fields_set and body.caption is not None:
        shot["caption"] = body.caption.strip()[:300]
    if "step" in body.model_fields_set:
        shot["step"] = body.step if (body.step is not None and body.step >= 1) else None
    db.update("findings", fid, {"screenshots": shots})
    return db.row_out(db.get("findings", fid))


@router.delete("/findings/{fid}/screenshots/{sid}")
def delete_screenshot(fid: str, sid: str):
    row = db.get("findings", fid)
    if not row:
        raise HTTPException(404, "Hallazgo no encontrado")
    finding = db.row_out(row)
    shots = finding.get("screenshots") or []
    shot = next((s for s in shots if s.get("id") == sid), None)
    if not shot:
        raise HTTPException(404, "Captura no encontrada")
    remaining = [s for s in shots if s.get("id") != sid]
    filename = shot.get("filename", "")
    if SCREENSHOT_FILE_RE.match(filename):
        path = db.SCREENSHOTS_DIR / filename
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass
    db.update("findings", fid, {"screenshots": remaining})
    return db.row_out(db.get("findings", fid))


@router.get("/screenshots/{filename}")
def get_screenshot(filename: str):
    if not SCREENSHOT_FILE_RE.match(filename):
        raise HTTPException(400, "Nombre de archivo inválido")
    path = db.SCREENSHOTS_DIR / filename
    if not path.exists():
        raise HTTPException(404, "Captura no encontrada")
    ext = path.suffix.lower()
    return FileResponse(str(path), media_type=MIME_BY_EXT.get(ext, "application/octet-stream"))
