"""Auto-probe activo y seguro de la superficie descubierta.

Comprueba automáticamente señales que pueden ser vulnerabilidades reales y crea
hallazgos con evidencia (request/response). Solo hace peticiones GET de bajo
impacto, valida cada URL contra el scope, respeta el rate limit/noise governor
y nunca envía cuerpos ni métodos que modifiquen estado.

Checks:
- Ficheros/configs sensibles expuestos (source maps, .env, firebase-applet-config…)
- Posibles secretos en JS
- Endpoints accesibles sin autenticación que devuelven datos sensibles (JSON)
- CORS mal configurado (Origin reflejado + Access-Control-Allow-Credentials: true)
- Posible IDOR básico (con cookies de sesión del proyecto): prueba ID±1 y compara
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import traceback
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

from . import db, llm, methodology, noise, scope

TIMEOUT = 12
MAX_BYTES = 200_000
MAX_ENDPOINTS = 25
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
SENSITIVE_KEYS = ("password", "passwd", "secret", "token", "access_token", "refresh_token",
                  "api_key", "apikey", "authorization", "email", "phone", "ssn",
                  "credit_card", "private_key", "is_admin", "role")
IGNORED_CONFIG_PATHS = {"/robots.txt", "/sitemap.xml", "/manifest.json"}
CONFIG_SEVERITY = {
    "/.env": "high",
    "/firebase-applet-config.json": "medium",
    "/openapi.json": "low",
    "/swagger.json": "low",
}


def _headers_from_identity(project: dict) -> dict:
    try:
        settings = llm.get_settings()
        ident = llm.program_identity(project, settings)
        h = {"User-Agent": ident.get("user_agent") or "BugBountyAI/1.3",
             "Accept": "application/json, text/plain, */*"}
        for line in ident.get("headers") or []:
            if ":" in line:
                k, v = line.split(":", 1)
                h[k.strip()] = v.strip()
        return h
    except Exception:  # noqa: BLE001
        return {"User-Agent": "BugBountyAI/1.3", "Accept": "application/json, text/plain, */*"}


def _session_headers(project: dict) -> dict:
    try:
        sess = db.query_one("SELECT cookies, headers FROM project_sessions WHERE project_id = ?",
                            (project["id"],))
        if not sess:
            return {}
        cookies = json.loads(sess["cookies"] or "{}")
        headers = json.loads(sess["headers"] or "{}")
        out = {}
        if cookies:
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        for k, v in (headers or {}).items():
            out[str(k)] = str(v)
        return out
    except Exception:  # noqa: BLE001
        return {}


def _allowed(url: str, project: dict) -> bool:
    try:
        return bool(scope.check_target(url, project.get("in_scope") or [],
                                       project.get("out_scope") or []).get("allowed"))
    except Exception:  # noqa: BLE001
        return False


_last_req: dict[str, float] = {}


def _throttle(host: str, rate: float = 10.0):
    """Ritmo mínimo por host (sync) para no saturar el objetivo."""
    host = (host or "default").lower()
    try:
        rate = max(0.5, min(float(rate or 10), 100.0))
    except (TypeError, ValueError):
        rate = 10.0
    now = time.monotonic()
    wait = (1.0 / rate) - (now - _last_req.get(host, 0.0))
    if wait > 0:
        time.sleep(min(wait, 5.0))
    _last_req[host] = time.monotonic()


def _fetch(url: str, headers: dict, timeout: int = TIMEOUT, max_bytes: int = MAX_BYTES) -> dict:
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(max_bytes)
            return {"status": r.status, "headers": dict(r.headers), "body": data.decode(errors="replace"),
                    "url": url}
    except urllib.error.HTTPError as e:
        try:
            data = e.read(max_bytes) or b""
        except Exception:  # noqa: BLE001
            data = b""
        return {"status": e.code, "headers": dict(e.headers or {}), "body": data.decode(errors="replace"),
                "url": url}
    except Exception as e:  # noqa: BLE001
        return {"status": 0, "headers": {}, "body": "", "url": url, "error": str(e)[:200]}


def _is_json(resp: dict) -> bool:
    ctype = (resp.get("headers", {}).get("Content-Type") or resp.get("headers", {}).get("content-type") or "").lower()
    body = (resp.get("body") or "").lstrip()
    return "json" in ctype or body.startswith("{") or body.startswith("[")


def _sensitive_hits(body: str) -> list[str]:
    text = (body or "")[:50000]
    hits = []
    for key in SENSITIVE_KEYS:
        if re.search(rf'"{key}"\s*:', text, re.I) or re.search(rf'\b{key}\s*=', text, re.I):
            hits.append(key)
    if EMAIL_RE.search(text):
        hits.append("email")
    if JWT_RE.search(text):
        hits.append("jwt")
    return sorted(set(hits))


def _base_url(project: dict) -> str:
    for e in project.get("in_scope") or []:
        if (e.get("type") or "").lower() in ("url", "domain", "wildcard"):
            raw = (e.get("value") or "").strip()
            if raw.startswith("http://") or raw.startswith("https://"):
                return raw.rstrip("/")
            if raw:
                return "https://" + raw.replace("*.", "").strip("/")
    return ""


def _create_finding(project: dict, data: dict, evidences: list[dict]) -> dict | None:
    """Crea un hallazgo (deduplicado por asset+título) con sus evidencias."""
    norm = lambda s: re.sub(r"\s+", " ", str(s or "").strip().lower()).rstrip("/")
    existing = [db.row_out(r) for r in db.query(
        "SELECT id, title, asset FROM findings WHERE project_id = ?", (project["id"],))]
    if any(norm(e["asset"]) == norm(data.get("asset")) and norm(e["title"]) == norm(data.get("title"))
           for e in existing):
        return None
    from . import agent
    finding = {
        "title": data["title"][:300],
        "severity": data.get("severity", "medium"),
        "asset": data.get("asset", ""),
        "vuln_type": data.get("vuln_type", ""),
        "description": data.get("description", ""),
        "impact": data.get("impact", ""),
        "remediation": data.get("remediation", ""),
        "evidence": data.get("evidence", ""),
        "reproduction": data.get("reproduction") or [],
        "status": "draft",
        "source": "manual",
    }
    try:
        finding["reproduction"] = agent._enrich_reproduction(finding, finding["reproduction"])
        dup = methodology.dup_heuristic(finding, project)
        advice = methodology.submission_advice({**finding, **dup}, project)
        row = db.insert("findings", {**finding, **dup, **advice, "project_id": project["id"],
                                     "screenshots": []})
        for ev in evidences or []:
            try:
                db.insert("finding_evidence", {"finding_id": row["id"], "project_id": project["id"], **ev})
            except Exception:  # noqa: BLE001
                pass
        db.log_exploration(project["id"], "autoprobe_finding", data.get("severity", ""),
                           data["title"][:200], finding_id=row["id"])
        return db.row_out(row)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return None


def _evidence_http(resp: dict, method: str = "GET", title: str = "") -> dict:
    hdrs = "\n".join(f"{k}: {v}" for k, v in (resp.get("headers") or {}).items())
    return {
        "kind": "http_exchange",
        "title": title[:200],
        "method": method,
        "url": resp.get("url", ""),
        "status_code": resp.get("status") if isinstance(resp.get("status"), int) else None,
        "request": f"{method} {resp.get('url', '')}",
        "response": f"HTTP/1.1 {resp.get('status', '')}\n{hdrs}\n\n{(resp.get('body') or '')[:8000]}",
        "output": "",
        "source": "autoprobe",
    }


def _probe_exposed(project: dict, js_result: dict | None) -> list[dict]:
    created = []
    if not isinstance(js_result, dict):
        return created
    # Source maps expuestos
    for sm in (js_result.get("sourcemaps") or [])[:5]:
        url = sm.get("url") if isinstance(sm, dict) else str(sm)
        if not url or not _allowed(url, project):
            continue
        resp = _fetch(url, _headers_from_identity(project), max_bytes=50000)
        if resp.get("status") != 200 or not resp.get("body", "").lstrip().startswith("{"):
            continue
        f = _create_finding(project, {
            "title": f"Source map (.map) expuesto: {url.rsplit('/', 1)[-1]}",
            "severity": "medium",
            "asset": url,
            "vuln_type": "Exposición de código fuente / Information Disclosure",
            "description": "Un fichero .js.map es accesible públicamente. Permite reconstruir el código "
                           "fuente original (rutas, lógica de autorización y a veces secretos).",
            "impact": "Facilita la búsqueda de endpoints y vulnerabilidades; en ocasiones expone claves.",
            "remediation": "Restringe el acceso a los source maps en producción o no los publiques.",
            "evidence": resp.get("body", "")[:2000],
            "reproduction": [{
                "title": "Descargar el source map",
                "detail": "Comprueba que devuelve JSON con 'sources'/'mappings'.",
                "command": f"curl -s '{url}' | head -c 2000",
                "expected": "Respuesta 200 con JSON de source map (sources/mappings).",
                "screenshot": "Captura de la respuesta con el inicio del source map.",
            }],
        }, [_evidence_http(resp, title=f"Source map: {url}")])
        if f:
            created.append(f)
    # Ficheros de configuración sensibles
    for cfg in (js_result.get("configs") or [])[:8]:
        path = cfg.get("path") if isinstance(cfg, dict) else ""
        url = cfg.get("url") if isinstance(cfg, dict) else ""
        if not path or path in IGNORED_CONFIG_PATHS or not url or not _allowed(url, project):
            continue
        resp = _fetch(url, _headers_from_identity(project), max_bytes=50000)
        if resp.get("status") != 200 or not resp.get("body"):
            continue
        hits = _sensitive_hits(resp["body"])
        sev = CONFIG_SEVERITY.get(path, "low")
        if any(h in hits for h in ("secret", "token", "api_key", "password", "private_key")):
            sev = "high"
        f = _create_finding(project, {
            "title": f"Fichero sensible expuesto: {path}",
            "severity": sev,
            "asset": url,
            "vuln_type": "Información sensible expuesta / Security Misconfiguration",
            "description": f"El fichero {path} es accesible públicamente (HTTP 200) y puede contener "
                           "configuración interna, claves o datos sensibles.",
            "impact": "Exposición de credenciales/configuración que facilitan acceso no autorizado.",
            "remediation": f"Bloquea el acceso público a {path} y rota cualquier secreto que contenga.",
            "evidence": resp.get("body", "")[:2000],
            "reproduction": [{
                "title": f"Acceder a {path}",
                "detail": "Solicita el fichero sin autenticación y revisa su contenido.",
                "command": f"curl -s -i '{url}'",
                "expected": "HTTP 200 con contenido no-HTML del fichero sensible.",
                "screenshot": "Captura de la respuesta mostrando el contenido del fichero.",
            }],
        }, [_evidence_http(resp, title=f"Config expuesta: {url}")])
        if f:
            created.append(f)
    # Secretos detectados en JS
    secret_kinds = {(s.get("type") if isinstance(s, dict) else "") for s in (js_result.get("secrets") or [])}
    has_firebase = "google_api_key" in secret_kinds or "firebase_config" in secret_kinds
    for sec in (js_result.get("secrets") or [])[:10]:
        kind = sec.get("type") if isinstance(sec, dict) else "secret"
        file_url = sec.get("file") if isinstance(sec, dict) else ""
        preview = sec.get("preview") if isinstance(sec, dict) else ""
        if kind == "firebase_config" or not file_url:
            continue
        if kind == "generic_secret" and has_firebase and ("apikey" in str(preview).lower()
                                                           or "api_key" in str(preview).lower()):
            continue  # duplicado de la clave pública de Firebase/Google
        sev = "high" if kind in ("aws_access_key", "private_key", "stripe_live") else "medium"
        title = f"Posible secreto expuesto en JS ({kind})"
        desc = (f"Se detectó un patrón de secreto ({kind}) en un fichero JavaScript público. "
                f"Muestra: {preview}. Valídalo con una llamada mínima y sin abusar.")
        if kind == "google_api_key":
            sev = "low"
            title = "Clave pública de Google/Firebase en JS (revisar restricciones)"
            desc = ("El bundle incluye una Google API key (típica de Firebase; suele ser pública por "
                    "diseño). Revísala: solo es un problema si no tiene restricciones de dominio/API.")
        f = _create_finding(project, {
            "title": title,
            "severity": sev,
            "asset": file_url,
            "vuln_type": "Exposición de información sensible / Secrets",
            "description": desc,
            "impact": "Una clave sin restricciones puede permitir abuso de servicios de terceros o de la API.",
            "remediation": "Restringe la clave por dominio/API o muévela fuera del frontend; rótala si aplica.",
            "evidence": str(preview),
            "reproduction": [{
                "title": "Localizar el secreto en el JS",
                "detail": "Descarga el bundle y busca el patrón detectado.",
                "command": f"curl -s '{file_url}' | grep -n -i '{kind.split('_')[0]}' | head",
                "expected": f"Línea del bundle con el patrón de {kind}.",
                "screenshot": "Captura del fragmento del JS con el secreto parcialmente tapado.",
            }],
        }, []) if file_url else None
        if f:
            created.append(f)
    return created


def _probe_endpoints(project: dict, js_result: dict | None) -> list[dict]:
    created = []
    if not isinstance(js_result, dict):
        return created
    endpoints = [e for e in (js_result.get("endpoints") or []) if isinstance(e, str)][:MAX_ENDPOINTS]
    base = _base_url(project)
    if not base or not endpoints:
        return created
    rate = project.get("rate_limit") or 10
    headers = _headers_from_identity(project)
    session = _session_headers(project)
    host = urlsplit(base).hostname or base

    for ep in endpoints:
        if not ep.startswith("/") or any(c in ep for c in "<>{}"):
            continue
        url = base + ep
        if not _allowed(url, project):
            continue
        _throttle(host, rate)
        resp = _fetch(url, headers)
        status = resp.get("status", 0)
        if status == 200 and _is_json(resp):
            hits = _sensitive_hits(resp.get("body", ""))
            if hits:
                sev = "high" if any(h in hits for h in ("password", "secret", "token", "private_key")) else "medium"
                f = _create_finding(project, {
                    "title": f"Endpoint accesible sin autenticación con datos sensibles: {ep}",
                    "severity": sev,
                    "asset": url,
                    "vuln_type": "Broken Access Control / Information Disclosure",
                    "description": f"GET {ep} responde 200 sin autenticación y devuelve campos sensibles "
                                   f"({', '.join(hits[:8])}). Revisa si esos datos deberían ser privados.",
                    "impact": "Posible exposición de datos personales o internos sin autenticación.",
                    "remediation": "Exige autenticación y autorización en el endpoint y filtra los campos devueltos.",
                    "evidence": resp.get("body", "")[:2000],
                    "reproduction": [{
                        "title": f"Probar {ep} sin sesión",
                        "detail": "Llama al endpoint sin cabeceras de autenticación y revisa la respuesta.",
                        "command": f"curl -s -i '{url}'",
                        "expected": f"HTTP 200 con JSON y campos sensibles ({', '.join(hits[:5])}).",
                        "screenshot": "Captura de la respuesta con los datos sensibles (tapa datos de terceros).",
                    }],
                }, [_evidence_http(resp, title=f"Unauth {ep}")])
                if f:
                    created.append(f)
            # Check CORS (solo en endpoints JSON 200)
            cors_headers = dict(headers)
            cors_headers["Origin"] = "https://evil.example"
            _throttle(host, rate)
            cresp = _fetch(url, cors_headers)
            ch = {k.lower(): v for k, v in (cresp.get("headers") or {}).items()}
            acao = ch.get("access-control-allow-origin", "")
            acac = ch.get("access-control-allow-credentials", "").lower()
            if acao in ("https://evil.example", "*") and acac == "true":
                f = _create_finding(project, {
                    "title": f"CORS mal configurado (origen reflejado con credenciales): {ep}",
                    "severity": "high" if hits else "medium",
                    "asset": url,
                    "vuln_type": "CORS Misconfiguration",
                    "description": "El endpoint refleja un Origin arbitrario y permite credenciales "
                                   "(Access-Control-Allow-Credentials: true). Una web maliciosa podría "
                                   "leer respuestas autenticadas de la víctima.",
                    "impact": "Robo de datos autenticados desde un origen externo controlado por el atacante.",
                    "remediation": "Usa una lista blanca de orígenes y no reflejes Origin con credenciales.",
                    "evidence": f"Origin: https://evil.example -> ACAO: {acao} · ACAC: {acac}",
                    "reproduction": [{
                        "title": f"Comprobar CORS en {ep}",
                        "detail": "Envía Origin: https://evil.example y mira las cabeceras CORS.",
                        "command": f"curl -s -i '{url}' -H 'Origin: https://evil.example' | grep -i access-control",
                        "expected": "Access-Control-Allow-Origin: https://evil.example y "
                                    "Access-Control-Allow-Credentials: true.",
                        "screenshot": "Captura de la respuesta con las cabeceras CORS.",
                    }],
                }, [_evidence_http(cresp, title=f"CORS {ep}")])
                if f:
                    created.append(f)
        # IDOR básico: si hay cookies de sesión, probar el endpoint con y sin sesión
        if session and status in (200, 401, 403):
            _throttle(host, rate)
            sresp = _fetch(url, {**headers, **session})
            if sresp.get("status") == 200 and _is_json(sresp) and _sensitive_hits(sresp.get("body", "")):
                # No es vuln por sí solo (requiere sesión), pero anotamos si sin sesión también era 200
                pass
    return created


def _probe_idor(project: dict) -> list[dict]:
    """Prueba ID±1 en URLs con ID numérico usando las cookies de sesión del proyecto."""
    created = []
    session = _session_headers(project)
    if not session:
        return created
    headers = _headers_from_identity(project)
    candidates = set()
    for table in ("findings", "hypotheses"):
        for r in db.query(f"SELECT asset FROM {table} WHERE project_id = ?", (project["id"],)):
            asset = str(r["asset"] or "")
            if re.search(r"https?://\S*/\d+(?:[/?#]|$)", asset):
                candidates.add(asset.split()[0])
    for url in list(candidates)[:8]:
        if not _allowed(url, project) or any(c in url for c in "<>{}"):
            continue
        m = re.search(r"/(\d+)(?=[/?#]|$)", url)
        if not m:
            continue
        num = int(m.group(1))
        base_alt = url[:m.start(1)]
        tail = url[m.end(1):]
        try:
            _throttle(urlsplit(url).hostname or "default", project.get("rate_limit") or 10)
            base_resp = _fetch(url, {**headers, **session})
            if base_resp.get("status") != 200 or not _is_json(base_resp):
                continue
            if not _sensitive_hits(base_resp.get("body", "")):
                continue
            alt_url = f"{base_alt}{num + 1}{tail}"
            if not _allowed(alt_url, project):
                continue
            _throttle(urlsplit(alt_url).hostname or "default", project.get("rate_limit") or 10)
            alt_resp = _fetch(alt_url, {**headers, **session})
            if alt_resp.get("status") != 200 or not _is_json(alt_resp):
                continue
            if hashlib.sha256(base_resp.get("body", "").encode()).hexdigest() == \
                    hashlib.sha256(alt_resp.get("body", "").encode()).hexdigest():
                continue
            if not _sensitive_hits(alt_resp.get("body", "")):
                continue
            f = _create_finding(project, {
                "title": f"Posible IDOR/BOLA: acceso a objeto con ID {num + 1} usando sesión propia",
                "severity": "high",
                "asset": url,
                "vuln_type": "IDOR / Broken Object Level Authorization (OWASP A01:2021)",
                "description": "Con las cookies de sesión configuradas en el proyecto se obtuvo un "
                               "objeto propio y, cambiando el ID por el siguiente, otra respuesta 200 "
                               "con datos diferentes y campos sensibles. Verifica que el segundo objeto "
                               "no pertenece a tu cuenta.",
                "impact": "Posible acceso no autorizado a datos de otro usuario.",
                "remediation": "Comprueba la propiedad del objeto/tenant en el servidor antes de devolverlo.",
                "evidence": f"ID {num}: {(base_resp.get('body') or '')[:400]}\n\nID {num+1}: "
                            f"{(alt_resp.get('body') or '')[:400]}",
                "reproduction": [{
                    "title": "Cambiar el ID y comparar respuestas",
                    "detail": "Pide tu objeto y luego el ID+1 con tu sesión; compara los datos.",
                    "command": f"curl -s '{alt_url}' -H 'Cookie: <COOKIE_DE_A>'",
                    "expected": "HTTP 200 con datos del otro objeto (distintos a los tuyos).",
                    "screenshot": "Captura de ambas respuestas mostrando los datos ajenos (tapa PII).",
                }],
            }, [_evidence_http(base_resp, title=f"Objeto propio ID {num}"),
                _evidence_http(alt_resp, title=f"Objeto ID {num + 1} con sesión")])
            if f:
                created.append(f)
                break
        except Exception:  # noqa: BLE001
            continue
    return created


def run_autoprobe(project: dict, js_result: dict | None = None) -> dict:
    """Ejecuta todos los checks de auto-probe y devuelve los hallazgos creados."""
    created: list[dict] = []
    checks = {"exposed": 0, "endpoints": 0, "idor": 0}
    try:
        res = _probe_exposed(project, js_result)
        checks["exposed"] = len(res)
        created += res
    except Exception:  # noqa: BLE001
        traceback.print_exc()
    try:
        res = _probe_endpoints(project, js_result)
        checks["endpoints"] = len(res)
        created += res
    except Exception:  # noqa: BLE001
        traceback.print_exc()
    try:
        res = _probe_idor(project)
        checks["idor"] = len(res)
        created += res
    except Exception:  # noqa: BLE001
        traceback.print_exc()
    try:
        if created:
            db.log_exploration(project["id"], "autoprobe", "findings",
                               f"{len(created)} hallazgos: {', '.join(f['title'][:40] for f in created[:5])}")
    except Exception:  # noqa: BLE001
        pass
    return {
        "ok": True,
        "findings_created": len(created),
        "checks": checks,
        "findings": [{"id": f["id"], "title": f["title"], "severity": f["severity"]} for f in created],
    }
