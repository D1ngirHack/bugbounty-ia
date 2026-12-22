"""Pipeline automático de descubrimiento: análisis JS + revisión de código OWASP.

Se ejecuta automáticamente al terminar el análisis de un escaneo (si el proyecto
tiene `auto_pipeline` activo) y también bajo demanda desde la API/UI.
"""
from __future__ import annotations

import traceback

from . import autoprobe, code_analysis, db, js_analysis


def _insert_hypotheses(project: dict, hyps: list, scan_id: str = "", source: str = "js") -> int:
    existing = {r["title"] for r in db.query(
        "SELECT title FROM hypotheses WHERE project_id = ?", (project["id"],))}
    created = 0
    for h in hyps or []:
        title = (h.get("title") or "").strip()
        if not title or title in existing:
            continue
        try:
            db.insert("hypotheses", {
                "project_id": project["id"], "scan_id": scan_id or None,
                "title": title, "asset": h.get("asset", ""),
                "category": h.get("category", "info"), "priority": h.get("priority", "medium"),
                "rationale": h.get("rationale", ""),
                "checklist": [dict(c, done=False) for c in (h.get("checklist") or [])],
                "source": source,
            })
            existing.add(title)
            created += 1
        except Exception:  # noqa: BLE001
            continue
    return created


def run_js_analysis(project: dict, scan_id: str = "", scan_outputs: str = "",
                    discover: bool = True) -> dict:
    """Extrae endpoints/sourcemaps/configs/secretos del JS in-scope y crea hipótesis."""
    js_urls = js_analysis.extract_js_urls(scan_outputs or "")
    if not js_urls and discover:
        js_urls = js_analysis.discover_js_urls(project)
    if not js_urls:
        return {"ok": True, "skipped": True, "reason": "Sin URLs .js en scope/salidas",
                "endpoints": [], "sourcemaps": [], "configs": [], "secrets": [],
                "hypotheses_created": 0}
    result = js_analysis.analyze(js_urls, project)
    hyps = js_analysis.as_hypotheses(result, project)
    created = _insert_hypotheses(project, hyps, scan_id, source="js")
    result["hypotheses_created"] = created
    result["ok"] = True
    try:
        db.log_exploration(project["id"], "auto_js", "done",
                           f"{len(result.get('endpoints') or [])} endpoints, "
                           f"{len(result.get('sourcemaps') or [])} sourcemaps, "
                           f"{len(result.get('configs') or [])} configs, {created} hipótesis")
    except Exception:  # noqa: BLE001
        pass
    return result


def run_code_review(project: dict) -> dict:
    """Revisión automática de repositorios in-scope (Owasp Top 10 + secretos)."""
    if not code_analysis.repo_entries(project):
        return {"ok": True, "skipped": True, "reason": "Sin repositorios «Otro activo» en scope"}
    result = code_analysis.analyze_project(project)
    try:
        db.log_exploration(project["id"], "auto_code", "done",
                           f"{result.get('files_scanned', 0)} ficheros · "
                           f"{result.get('created', 0)} hallazgos")
    except Exception:  # noqa: BLE001
        pass
    return result


def run_auto(project: dict, scan_id: str = "", scan_outputs: str = "",
             discover: bool = True) -> dict:
    """Ejecuta todo el descubrimiento automático disponible para el proyecto."""
    out = {"js": None, "code": None, "autoprobe": None}
    try:
        out["js"] = run_js_analysis(project, scan_id, scan_outputs, discover=discover)
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        out["js"] = {"ok": False, "error": str(e)[:200]}
    try:
        out["code"] = run_code_review(project)
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        out["code"] = {"ok": False, "error": str(e)[:200]}
    try:
        if isinstance(out.get("js"), dict) and not out["js"].get("skipped"):
            out["autoprobe"] = autoprobe.run_autoprobe(project, out["js"])
        else:
            out["autoprobe"] = {"ok": True, "skipped": True, "findings_created": 0,
                                "checks": {}, "findings": []}
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        out["autoprobe"] = {"ok": False, "error": str(e)[:200], "findings_created": 0}
    return out
