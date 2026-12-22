"""Cobertura/bitácora de exploración y exportación de resultados (JSON/Markdown/CSV)."""
import csv
import io
import json
from datetime import datetime

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from .. import agent, auto_pipeline, db

router = APIRouter(prefix="/api", tags=["insights"])


def _scope_values(project: dict) -> list[str]:
    vals = []
    for e in project.get("in_scope") or []:
        v = (e.get("value") or "").strip()
        if v:
            vals.append(v)
    return vals


def _norm_asset(v: str) -> str:
    v = (v or "").strip().lower()
    for p in ("https://", "http://"):
        if v.startswith(p):
            v = v[len(p):]
    if v.startswith("*."):
        v = v[2:]
    return v.rstrip("/")


@router.get("/projects/{pid}/coverage")
def coverage(pid: str):
    """Resumen de cobertura por activo + bitácora de exploración reciente."""
    project_row = db.get("projects", pid)
    if not project_row:
        raise HTTPException(404, "Proyecto no encontrado")
    project = db.row_out(project_row)
    findings = [db.row_out(r) for r in db.query("SELECT * FROM findings WHERE project_id = ?", (pid,))]
    hyps = [db.row_out(r) for r in db.query("SELECT * FROM hypotheses WHERE project_id = ?", (pid,))]
    checks = [db.row_out(r) for r in db.query("SELECT * FROM checklists WHERE project_id = ?", (pid,))]
    evidence_count = db.query_one(
        "SELECT COUNT(*) c FROM finding_evidence WHERE project_id = ?", (pid,))["c"]
    log_rows = db.query(
        "SELECT * FROM exploration_log WHERE project_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 100",
        (pid,))

    assets = []
    seen = set()
    candidates = []
    for v in _scope_values(project):
        candidates.append(v)
    for f in findings:
        if f.get("asset"):
            candidates.append(f["asset"])
    for v in candidates:
        n = _norm_asset(v)
        if not n or n in seen:
            continue
        seen.add(n)
        f_match = [f for f in findings if n in _norm_asset(f.get("asset", "")) or _norm_asset(f.get("asset", "")) in n]
        h_match = [h for h in hyps if n in _norm_asset(h.get("asset", "")) or _norm_asset(h.get("asset", "")) in n]
        c_match = [c for c in checks if n in _norm_asset(c.get("asset", ""))]
        assets.append({
            "asset": v,
            "findings": len(f_match),
            "verified": len([f for f in f_match if f.get("status") in ("verified", "reported", "accepted")]),
            "hypotheses": len(h_match),
            "hypotheses_confirmed": len([h for h in h_match if h.get("status") == "confirmed"]),
            "hypotheses_discarded": len([h for h in h_match if h.get("status") == "discarded"]),
            "checklists": len(c_match),
        })

    log = [db.row_out(r) for r in log_rows]
    summary = {
        "assets": len(assets),
        "findings": len(findings),
        "findings_verified": len([f for f in findings if f.get("status") in ("verified", "reported", "accepted")]),
        "findings_high_critical": len([f for f in findings if f.get("severity") in ("high", "critical")]),
        "hypotheses": len(hyps),
        "hypotheses_confirmed": len([h for h in hyps if h.get("status") == "confirmed"]),
        "hypotheses_discarded": len([h for h in hyps if h.get("status") == "discarded"]),
        "checklists": len(checks),
        "evidence": evidence_count,
        "retests": sum(int(f.get("retest_count") or 0) for f in findings),
        "exploration_events": db.query_one(
            "SELECT COUNT(*) c FROM exploration_log WHERE project_id = ?", (pid,))["c"],
    }
    return {"summary": summary, "assets": assets, "log": log}


def _markdown_export(project: dict, findings: list[dict], hyps: list[dict]) -> str:
    lines = [f"# {project.get('name', 'Proyecto')}", ""]
    if project.get("description"):
        lines += [project["description"], ""]
    lines.append(f"- Plataforma: {project.get('platform', '')}")
    lines.append(f"- Fecha de exportación: {datetime.now().isoformat(timespec='seconds')}")
    lines.append(f"- Hallazgos: {len(findings)} · Hipótesis: {len(hyps)}")
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append(f"## {i}. {f.get('title', 'Hallazgo')}")
        lines.append("")
        lines.append(f"- **Severidad:** {f.get('severity', '')}")
        if f.get("cvss") is not None:
            lines.append(f"- **CVSS:** {f.get('cvss')} {f.get('cvss_vector') or ''}".strip())
        if f.get("cwe"):
            lines.append(f"- **CWE:** {f.get('cwe')}")
        if f.get("vuln_type"):
            lines.append(f"- **Tipo:** {f.get('vuln_type')}")
        lines.append(f"- **Activo:** {f.get('asset', '')}")
        lines.append(f"- **Estado:** {f.get('status', '')}")
        if f.get("priority"):
            lines.append(f"- **Prioridad:** {f.get('priority')}")
        if f.get("report_worthy"):
            lines.append(f"- **¿Enviar?:** {f.get('report_worthy')}")
        if f.get("payout_min") is not None and f.get("payout_max") is not None:
            lines.append(f"- **Pago orientativo:** {f.get('payout_min')}–{f.get('payout_max')} {f.get('payout_currency', '')}")
        if f.get("owasp"):
            lines.append(f"- **OWASP:** {f.get('owasp')}")
        if f.get("last_retest_verdict"):
            lines.append(f"- **Último retest:** {f.get('last_retest_verdict')} ({f.get('last_retest_at')})")
        lines.append("")
        if f.get("description"):
            lines += ["### Descripción", "", f["description"], ""]
        if f.get("impact"):
            lines += ["### Impacto", "", f["impact"], ""]
        if f.get("evidence"):
            lines += ["### Evidencia", "", "```", f["evidence"], "```", ""]
        repro = f.get("reproduction") or []
        if repro:
            lines.append("### Pasos de reproducción")
            for j, s in enumerate(repro, 1):
                lines.append(f"{j}. **{s.get('title', '')}**")
                if s.get("detail"):
                    lines.append(f"   {s.get('detail', '')}")
                if s.get("command"):
                    lines.append("   ```bash")
                    lines.append(f"   {s.get('command', '')}")
                    lines.append("   ```")
                if s.get("expected"):
                    lines.append(f"   *Esperas encontrar:* {s.get('expected', '')}")
            lines.append("")
        if f.get("remediation"):
            lines += ["### Remediación", "", f["remediation"], ""]
    if hyps:
        lines.append("## Hipótesis de ataque")
        lines.append("")
        for h in hyps:
            lines.append(f"- [{h.get('priority', '')}] {h.get('title', '')} — {h.get('asset', '')} ({h.get('status', '')})")
        lines.append("")
    return "\n".join(lines)


@router.get("/projects/{pid}/export")
def export_project(pid: str, format: str = "json"):
    """Exporta proyecto + hallazgos en JSON, Markdown o CSV."""
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    project = db.row_out(row)
    findings = [db.row_out(r) for r in db.query("SELECT * FROM findings WHERE project_id = ? ORDER BY created_at DESC", (pid,))]
    hyps = [db.row_out(r) for r in db.query("SELECT * FROM hypotheses WHERE project_id = ?", (pid,))]
    base = f"proyecto-{pid}"
    if format == "json":
        data = {"project": project, "findings": findings, "hypotheses": hyps,
                "exported_at": datetime.now().isoformat(timespec="seconds")}
        return Response(json.dumps(data, ensure_ascii=False, indent=2),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{base}.json"'})
    if format == "markdown" or format == "md":
        return Response(_markdown_export(project, findings, hyps),
                        media_type="text/markdown; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{base}.md"'})
    if format == "csv":
        buf = io.StringIO()
        cols = ["id", "title", "severity", "cvss", "cvss_vector", "cwe", "asset", "vuln_type",
                "status", "priority", "report_worthy", "payout_min", "payout_max", "payout_currency",
                "description", "impact", "remediation", "evidence", "owasp", "last_retest_verdict",
                "retest_count"]
        w = csv.writer(buf)
        w.writerow(cols)
        for f in findings:
            w.writerow([f.get(c, "") if f.get(c) is not None else "" for c in cols])
        return Response(buf.getvalue(),
                        media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{base}.csv"'})
    raise HTTPException(400, "Formato no soportado (json, markdown o csv)")


@router.post("/projects/{pid}/auto-discover")
async def auto_discover(pid: str):
    """Lanza el descubrimiento automático: análisis JS + revisión de código OWASP + triaje."""
    row = db.get("projects", pid)
    if not row:
        raise HTTPException(404, "Proyecto no encontrado")
    project = db.row_out(row)
    import asyncio

    result = await asyncio.to_thread(auto_pipeline.run_auto, project, "", "")
    triage = None
    try:
        triage = await agent.run_triage(project)
    except Exception as e:  # noqa: BLE001
        triage = {"error": str(e)[:200]}
    db.log_exploration(pid, "auto_discover", "done",
                       f"JS endpoints={len((result.get('js') or {}).get('endpoints') or [])} · "
                       f"code created={(result.get('code') or {}).get('created', 0)}")
    return {"result": result, "triage": triage}
