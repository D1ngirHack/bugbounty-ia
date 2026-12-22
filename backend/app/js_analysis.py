"""Análisis ligero de JavaScript de un objetivo in-scope.

Extrae endpoints /api/... de los bundles JS, detecta source maps (.map) expuestos,
busca secretos (API keys, claves privadas) y sondea ficheros de configuración
habituales (firebase-applet-config.json, robots.txt, .env, swagger/openapi…).

Solo hace peticiones GET de bajo impacto y valida cada URL contra el scope del
proyecto antes de tocarla. Pensado para usarse desde la API y la UI como un
complemento del escaneo (fase JS).
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

from . import scope

MAX_JS_FILES = 12
MAX_JS_BYTES = 4 * 1024 * 1024
TIMEOUT = 15
MAX_OUTPUT = 30000

JS_URL_RE = re.compile(r"https?://[^\s\"'<>()]+?\.(?:js|mjs)(?:\?[^\s\"'<>()]*)?", re.I)
ENDPOINT_RE = re.compile(r"""["'`](/api/[A-Za-z0-9_\-./{}$:]+)["'`]""")
GENERIC_PATH_RE = re.compile(r"""["'`](/(?:auth|login|register|admin|users?|profile|settings|uploads?|files?|invites?|interview|stripe|webhook|graphql)[A-Za-z0-9_\-./{}$:]*)["'`]""", re.I)
SOURCEMAP_RE = re.compile(r"(?m)^//# sourceMappingURL=([^\s]+)")
SECRET_PATTERNS = {
    "firebase_config": re.compile(r"firebase-applet-config\.json", re.I),
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "bearer_token": re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}"),
    "stripe_live": re.compile(r"sk_live_[0-9A-Za-z]{10,}"),
    "generic_secret": re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*[\"'][^\"']{12,}[\"']"),
}
CONFIG_PATHS = (
    "/firebase-applet-config.json",
    "/.env",
    "/robots.txt",
    "/sitemap.xml",
    "/manifest.json",
    "/openapi.json",
    "/swagger.json",
)
UA = "BugBounty-AI-JSAnalysis/1.0"


def _fetch(url: str, max_bytes: int = MAX_JS_BYTES, timeout: int = TIMEOUT) -> dict:
    """GET sencillo con límite de tamaño y sin leer más allá de max_bytes."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = getattr(r, "status", 200)
            data = r.read(max_bytes + 1)
            truncated = len(data) > max_bytes
            content_type = r.headers.get("Content-Type", "")
            return {"url": url, "status": status, "data": data[:max_bytes], "truncated": truncated,
                    "content_type": content_type}
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "data": b"", "truncated": False, "content_type": ""}
    except Exception as e:  # noqa: BLE001
        return {"url": url, "status": 0, "data": b"", "truncated": False, "content_type": "",
                "error": str(e)[:200]}


def _allowed(url: str, project: dict) -> bool:
    try:
        v = scope.check_target(url, project.get("in_scope") or [], project.get("out_scope") or [])
        return bool(v.get("allowed"))
    except Exception:  # noqa: BLE001
        return False


def _decode(data: bytes) -> str:
    for enc in ("utf-8", "latin-1"):
        try:
            return data.decode(enc, errors="replace")
        except Exception:  # noqa: BLE001
            continue
    return ""


def _is_html(data: bytes, content_type: str = "") -> bool:
    """True si la respuesta es HTML (p. ej. fallback SPA index.html con status 200)."""
    if "html" in (content_type or "").lower():
        return True
    head = (data or b"")[:400].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html") or b"<html" in head[:200]


def _looks_like_sourcemap(data: bytes) -> bool:
    if not data or _is_html(data):
        return False
    try:
        txt = data[:4096].decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return False
    return ('"mappings"' in txt or '"sources"' in txt) and '"version"' in txt


def extract_js_urls(text: str) -> list[str]:
    """URLs de ficheros .js/.mjs encontradas en un texto (salidas de scan, HTML…)."""
    seen, out = set(), []
    for m in JS_URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(",.;")
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+\.(?:js|mjs)(?:\?[^"']*)?)["']""", re.I)


def discover_js_urls(project: dict) -> list[str]:
    """Descarga la(s) página(s) in-scope y extrae URLs de <script src=...>."""
    project = project or {}
    roots = []
    for entry in project.get("in_scope") or []:
        if entry.get("type") in ("url", "domain", "wildcard"):
            raw = entry.get("value", "")
            if raw.startswith("http"):
                roots.append(raw)
            elif raw:
                roots.append("https://" + raw.replace("*.", ""))
    urls, seen = [], set()
    for root in roots[:4]:
        if not _allowed(root, project):
            continue
        f = _fetch(root, max_bytes=400_000, timeout=10)
        if f.get("status") == 200 and f.get("data"):
            html = _decode(f["data"])
            for m in SCRIPT_SRC_RE.finditer(html):
                u = urljoin(root, m.group(1))
                if u not in seen:
                    seen.add(u)
                    urls.append(u)
            for m in JS_URL_RE.finditer(html):
                u = m.group(0).rstrip(",.;")
                if u not in seen:
                    seen.add(u)
                    urls.append(u)
    return urls


def analyze(js_urls: list[str], project: dict) -> dict:
    """Analiza los bundles JS indicados (solo URLs in-scope).

    Devuelve dict con js_files, endpoints, sourcemaps, configs y secretos.
    """
    project = project or {}
    result = {"js_files": [], "endpoints": [], "sourcemaps": [], "configs": [], "secrets": []}
    seen_endpoints, seen_secrets = set(), set()
    js_urls = [u for u in dict.fromkeys(js_urls or []) if _allowed(u, project)][:MAX_JS_FILES]
    origins = []
    for u in js_urls:
        p = urlsplit(u)
        if p.scheme and p.netloc:
            origin = f"{p.scheme}://{p.netloc}"
            if origin not in origins:
                origins.append(origin)
    if not origins:
        for entry in project.get("in_scope") or []:
            if entry.get("type") in ("url", "domain", "wildcard"):
                raw = entry.get("value", "")
                if raw.startswith("http"):
                    p = urlsplit(raw)
                    origins.append(f"{p.scheme}://{p.netloc}")
                elif raw:
                    origins.append("https://" + raw.replace("*.", ""))
    # Analizar cada bundle JS
    for u in js_urls:
        f = _fetch(u)
        entry = {"url": u, "status": f.get("status", 0), "bytes": len(f.get("data") or b""),
                 "endpoints": [], "sourcemap": None}
        if f.get("status") == 200 and f.get("data"):
            text = _decode(f["data"])
            found = set()
            for m in ENDPOINT_RE.finditer(text):
                found.add(m.group(1))
            for m in GENERIC_PATH_RE.finditer(text):
                found.add(m.group(1))
            for ep in sorted(found):
                entry["endpoints"].append(ep)
                if ep not in seen_endpoints:
                    seen_endpoints.add(ep)
            # Source map: comentario o URL + .map
            sm_urls = set()
            for m in SOURCEMAP_RE.finditer(text):
                sm_urls.add(urljoin(u, m.group(1).strip()))
            sm_urls.add(u.split("?")[0] + ".map")
            for sm in sm_urls:
                if not _allowed(sm, project):
                    continue
                sf = _fetch(sm, max_bytes=65536, timeout=8)
                if sf.get("status") == 200 and _looks_like_sourcemap(sf.get("data") or b""):
                    entry["sourcemap"] = sm
                    result["sourcemaps"].append({"url": sm, "status": sf.get("status"),
                                                 "size_hint": len(sf.get("data") or b"")})
                    break
            # Secretos
            for kind, rx in SECRET_PATTERNS.items():
                m = rx.search(text)
                if m:
                    preview = m.group(0)
                    if len(preview) > 12:
                        preview = preview[:8] + "…" + preview[-4:]
                    key = (kind, preview)
                    if key not in seen_secrets:
                        seen_secrets.add(key)
                        result["secrets"].append({"type": kind, "file": u, "preview": preview})
        result["js_files"].append(entry)

    # Probar configs habituales en cada origen (GET de bajo impacto)
    for origin in origins[:4]:
        for path in CONFIG_PATHS:
            url = origin + path
            if not _allowed(url, project):
                continue
            f = _fetch(url, max_bytes=4096, timeout=8)
            status = f.get("status", 0)
            data = f.get("data") or b""
            ctype = f.get("content_type", "")
            if status == 200 and data and not _is_html(data, ctype):
                text = _decode(data)
                # Un JSON de config debe parecer JSON; evita falsos positivos de texto raro.
                if path.endswith(".json") and not text.lstrip().startswith(("{", "[")):
                    continue
                result["configs"].append({
                    "url": url, "path": path, "status": status,
                    "size": len(data),
                    "preview": text[:400],
                })
    # Detectar firebase config referenciada en configs
    for cfg in result["configs"]:
        if cfg["path"] == "/firebase-applet-config.json":
            result["secrets"].append({"type": "firebase_config_public",
                                      "file": cfg["url"], "preview": cfg["preview"][:120]})
    result["endpoints"] = sorted(seen_endpoints)
    result["truncated"] = any(x.get("truncated") for x in result["js_files"])
    return result


def as_hypotheses(result: dict, project: dict) -> list[dict]:
    """Convierte los hallazgos del análisis JS en hipótesis de ataque."""
    hyps = []
    eps = result.get("endpoints") or []
    if eps:
        raw = next((e.get("value") for e in project.get("in_scope") or []
                    if e.get("type") in ("url", "domain", "wildcard")), "")
        if raw.startswith("http://") or raw.startswith("https://"):
            asset = raw
            base = raw.rstrip("/")
        elif raw:
            asset = "https://" + raw.replace("*.", "")
            base = asset.rstrip("/")
        else:
            asset = ""
            base = ""
        hyps.append({
            "title": f"Endpoints descubiertos en JS ({len(eps)} rutas)",
            "asset": asset,
            "category": "info",
            "priority": "high",
            "rationale": "El bundle JS expone rutas de API que no aparecen en el crawl: "
                         + ", ".join(eps[:12]) +
                         ". Pruébalas para buscar IDOR/BFLA, mass assignment y lógica de negocio.",
            "checklist": [
                {"title": f"Probar {ep}", "detail": "Llámala con tu sesión y sin sesión; mira si exige auth y si valida propiedad/rol.",
                 "command": f"curl -s -i '{base}{ep}' -H 'Authorization: Bearer <TOKEN_DE_A>'"
                            if base else f"curl -s -i '<URL_IN_SCOPE>{ep}' -H 'Authorization: Bearer <TOKEN_DE_A>'",
                 "done": False}
                for ep in eps[:8]
            ],
        })
    if result.get("sourcemaps"):
        hyps.append({
            "title": "Source maps (.map) expuestos",
            "asset": result["sourcemaps"][0]["url"],
            "category": "secrets",
            "priority": "high",
            "rationale": "Los ficheros .js.map permiten reconstruir el código fuente original (rutas, "
                         "comentarios, lógica de autorización y a veces secretos).",
            "checklist": [
                {"title": "Descargar el source map", "detail": "Comprueba que contiene sources y sourcesContent.",
                 "command": f"curl -s '{result['sourcemaps'][0]['url']}' | head -c 2000", "done": False},
                {"title": "Revisar rutas/secretos en el código", "detail": "Busca endpoints, claves y lógica de auth.",
                 "command": "grep -oE '\"/api/[^\"]+\"' bundle.js.map | sort -u | head -30", "done": False},
            ],
        })
    if result.get("configs"):
        paths = ", ".join(c["path"] for c in result["configs"])
        hyps.append({
            "title": f"Ficheros de configuración expuestos ({paths})",
            "asset": result["configs"][0]["url"],
            "category": "secrets",
            "priority": "medium",
            "rationale": "Ficheros como firebase-applet-config.json, .env o swagger.json pueden filtrar "
                         "claves, endpoints internos o configuración de backend.",
            "checklist": [
                {"title": f"Revisar {c['path']}", "detail": "Comprueba si contiene claves, URLs internas o datos sensibles.",
                 "command": f"curl -s '{c['url']}' | head -c 1000", "done": False}
                for c in result["configs"][:5]
            ],
        })
    if result.get("secrets"):
        kinds = ", ".join(sorted({s["type"] for s in result["secrets"]}))
        hyps.append({
            "title": f"Posibles secretos en JS/config ({kinds})",
            "asset": result["secrets"][0]["file"],
            "category": "secrets",
            "priority": "high",
            "rationale": "Se detectaron patrones de claves/tokens. Valídalos con la llamada mínima y sin abusar.",
            "checklist": [
                {"title": "Validar el secreto sin abusar", "detail": "Comprueba su validez con una petición mínima y documenta permisos.",
                 "command": "", "done": False}
            ],
        })
    return hyps
