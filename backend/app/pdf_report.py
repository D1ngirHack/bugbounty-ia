"""Professional PDF vulnerability reports (ReportLab, pure Python, cross-platform).

Layout aligned with what HackerOne / Bugcrowd / Secur0 triage expects:
cover, executive summary with severity distribution, scope & methodology,
findings index, detailed finding pages with a transparent CVSS v3.1 base-score
calculation, numbered reproduction steps, screenshot instructions, embedded
visual evidence (screenshots), impact, remediation, references and appendices.
"""
import html
import json
import re
from datetime import datetime, timezone

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    Image as RLImage,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
    XPreformatted,
)

from . import cvss, db
from .llm import get_settings

SEV_COLORS = {
    "critical": colors.HexColor("#7c1d6f"),
    "high": colors.HexColor("#c0392b"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#64748b"),
}
SEV_LIGHT = {
    "critical": colors.HexColor("#f5e8f3"),
    "high": colors.HexColor("#fbeaea"),
    "medium": colors.HexColor("#fdf3e2"),
    "low": colors.HexColor("#e8f0fd"),
    "info": colors.HexColor("#eef2f6"),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_LIST = ("critical", "high", "medium", "low", "info")
NAVY = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748b")
BORDER = colors.HexColor("#e2e8f0")
LIGHT = colors.HexColor("#f8fafc")
TEAL = colors.HexColor("#0f766e")

LABELS = {
    "en": {
        "brand": "BugBounty AI",
        "report_title": "Security Vulnerability Report",
        "report_kicker": "VULNERABILITY DISCLOSURE REPORT",
        "program": "Program", "platform": "Platform", "date": "Date", "researcher": "Researcher",
        "program_url": "Program URL", "reference": "Report reference", "classification": "Classification",
        "classification_value": "Confidential",
        "confidential": "CONFIDENTIAL - Submitted under responsible disclosure according to the program's vulnerability disclosure / bug bounty policy. Do not distribute outside the receiving security team.",
        "prepared_by": "Prepared by", "prepared_for": "Prepared for",
        "risk_overview": "Risk overview", "overall_risk": "Overall risk",
        "summary": "Executive Summary", "findings_count": "Findings",
        "col_id": "#", "col_title": "Title", "col_sev": "Severity", "col_cvss": "CVSS",
        "col_asset": "Affected asset", "col_cwe": "CWE", "col_status": "Status",
        "severity": "Severity", "cvss": "CVSS v3.1 score", "cvss_vector": "CVSS v3.1 vector",
        "cwe": "CWE", "asset": "Affected asset", "type": "Vulnerability type",
        "description": "Description", "reproduction": "Steps to Reproduce",
        "impact": "Impact", "remediation": "Remediation",
        "evidence": "Supporting Evidence", "step": "Step", "no_findings": "No findings selected.",
        "visual_evidence": "Visual Evidence (Screenshots)", "screenshot_required": "Screenshot required",
        "no_screenshots": "No screenshots attached to this finding yet.",
        "figure": "Figure", "step_ref": "Step",
        "status": "Status", "source": "Source", "created": "Created", "updated": "Updated",
        "dup_risk": "Duplicate risk", "methodology": "Scope and Methodology",
        "in_scope": "In-scope assets", "out_scope": "Out-of-scope assets", "rules": "Program rules",
        "none_defined": "None defined", "scope_note": "Every target was validated against the program scope before testing; out-of-scope exclusions always prevail.",
        "methodology_text": "Testing followed a manual-first methodology (OWASP WSTG checklists, business-logic and access-control analysis) supported by non-intrusive reconnaissance and verification. The findings below were reviewed manually and reproduced only with least-privilege, non-destructive proof of concepts.",
        "cvss_method": "Vulnerability scoring uses the CVSS v3.1 Base Score specification (FIRST). The metric values and the calculation breakdown are shown for every finding so the triage team can independently verify the rating.",
        "scan_trace": "Testing traceability", "scan_id": "Scan", "phases": "Phases", "plan": "Plan",
        "tools_used": "Tools used", "no_scans": "No automated scans are linked to these findings; they were documented through manual review.",
        "cvss_calc": "Vulnerability Calculation (CVSS v3.1)",
        "metric": "Metric", "value": "Value", "weight": "Weight", "subscore": "Sub-score",
        "iss": "Impact Sub-Score (ISS)", "impact_sub": "Impact", "exploitability": "Exploitability",
        "formula": "Formula", "base_score": "Base score", "rating": "Severity rating",
        "score_manual": "No CVSS vector was provided for this finding. The score shown was entered manually.",
        "score_missing": "No CVSS score has been assigned to this finding yet.",
        "cvss_note": "Base score only; temporal and environmental metrics are not applied unless stated otherwise.",
        "references": "References", "ref_cwe": "CWE definition", "ref_cvss": "CVSS v3.1 specification",
        "ref_owasp": "OWASP Cheat Sheet Series", "ref_program": "Program policy / scope",
        "appendix_a": "Appendix A - CVSS v3.1 Base Score Reference",
        "appendix_a_text": "The CVSS v3.1 Base Score combines exploitability metrics (Attack Vector, Attack Complexity, Privileges Required, User Interaction) and impact metrics (Confidentiality, Integrity, Availability), adjusted by Scope. Scores are rounded up to one decimal place as defined by FIRST.",
        "appendix_b": "Appendix B - Scope and Rules Snapshot",
        "appendix_c": "Appendix C - Evidence Checklist",
        "evidence_checklist_text": "Attach the following visual evidence when submitting each finding to the program platform:",
        "status_draft": "Draft", "status_verified": "Verified", "status_reported": "Reported",
        "status_accepted": "Accepted", "status_rejected": "Rejected", "status_duplicate": "Duplicate",
        "status_informative": "Informative",
        "sev_critical": "Critical", "sev_high": "High", "sev_medium": "Medium",
        "sev_low": "Low", "sev_info": "Informational", "sev_none": "None",
        "src_ai": "AI agent", "src_manual": "Manual",
        "dup_high": "High", "dup_medium": "Medium", "dup_low": "Low",
        "pages": "Page", "of": "of", "generated": "Generated with BugBounty AI",
        "finding": "Finding", "count": "Count", "share": "Share", "distribution": "Severity distribution",
        "max_cvss": "Highest CVSS", "avg_cvss": "Average CVSS", "total_findings": "Total findings",
        "summary_line": ("This report includes {n} finding(s) for {name} ({platform}). Severity distribution: "
                         "{critical} critical, {high} high, {medium} medium, {low} low and {info} informational. "
                         "The highest CVSS v3.1 base score is {max} and the average is {avg}. The overall risk of "
                         "this report is rated {overall}."),
        "summary_no_scores": "No numeric CVSS score is available; the overall risk is derived from the assigned severities.",
        "tl_dr": "Executive summary",
        "trace_tool": "No tools were recorded for this finding.",
    },
    "es": {
        "brand": "BugBounty AI",
        "report_title": "Informe de Vulnerabilidades de Seguridad",
        "report_kicker": "INFORME DE DIVULGACIÓN DE VULNERABILIDADES",
        "program": "Programa", "platform": "Plataforma", "date": "Fecha", "researcher": "Investigador",
        "program_url": "URL del programa", "reference": "Referencia del informe", "classification": "Clasificación",
        "classification_value": "Confidencial",
        "confidential": "CONFIDENCIAL - Enviado bajo divulgación responsable según la política de divulgación / bug bounty del programa. No lo distribuyas fuera del equipo de seguridad destinatario.",
        "prepared_by": "Elaborado por", "prepared_for": "Preparado para",
        "risk_overview": "Resumen de riesgo", "overall_risk": "Riesgo global",
        "summary": "Resumen ejecutivo", "findings_count": "Hallazgos",
        "col_id": "#", "col_title": "Título", "col_sev": "Severidad", "col_cvss": "CVSS",
        "col_asset": "Activo afectado", "col_cwe": "CWE", "col_status": "Estado",
        "severity": "Severidad", "cvss": "Puntuación CVSS v3.1", "cvss_vector": "Vector CVSS v3.1",
        "cwe": "CWE", "asset": "Activo afectado", "type": "Tipo de vulnerabilidad",
        "description": "Descripción", "reproduction": "Pasos para reproducir",
        "impact": "Impacto", "remediation": "Remediación",
        "evidence": "Evidencia de soporte", "step": "Paso", "no_findings": "No hay hallazgos seleccionados.",
        "visual_evidence": "Evidencia visual (capturas de pantalla)", "screenshot_required": "Captura requerida",
        "no_screenshots": "Todavía no hay capturas adjuntas a este hallazgo.",
        "figure": "Figura", "step_ref": "Paso",
        "status": "Estado", "source": "Origen", "created": "Creado", "updated": "Actualizado",
        "dup_risk": "Riesgo de duplicado", "methodology": "Alcance y metodología",
        "in_scope": "Activos in-scope", "out_scope": "Activos out-of-scope", "rules": "Reglas del programa",
        "none_defined": "No definido", "scope_note": "Todos los objetivos se validaron contra el scope del programa antes de probarlos; las exclusiones fuera de scope siempre prevalecen.",
        "methodology_text": "Las pruebas siguieron una metodología manual-first (checklists OWASP WSTG, análisis de lógica de negocio y control de acceso) apoyada en reconocimiento y verificación no intrusivos. Los hallazgos se revisaron manualmente y se reprodujeron solo con pruebas de concepto de mínimo privilegio y no destructivas.",
        "cvss_method": "La puntuación de vulnerabilidades utiliza la especificación CVSS v3.1 Base Score (FIRST). Para cada hallazgo se muestran las métricas y el desglose del cálculo para que el equipo de triage pueda verificar la valoración de forma independiente.",
        "scan_trace": "Trazabilidad de las pruebas", "scan_id": "Escaneo", "phases": "Fases", "plan": "Plan",
        "tools_used": "Herramientas usadas", "no_scans": "No hay escaneos automáticos vinculados a estos hallazgos; se documentaron mediante revisión manual.",
        "cvss_calc": "Cálculo de la vulnerabilidad (CVSS v3.1)",
        "metric": "Métrica", "value": "Valor", "weight": "Peso", "subscore": "Subíndice",
        "iss": "Subíndice de impacto (ISS)", "impact_sub": "Impacto", "exploitability": "Explotabilidad",
        "formula": "Fórmula", "base_score": "Puntuación base", "rating": "Calificación de severidad",
        "score_manual": "No se proporcionó vector CVSS para este hallazgo. La puntuación mostrada se introdujo manualmente.",
        "score_missing": "Este hallazgo aún no tiene puntuación CVSS asignada.",
        "cvss_note": "Solo puntuación base; las métricas temporales y ambientales no se aplican salvo indicación contraria.",
        "references": "Referencias", "ref_cwe": "Definición CWE", "ref_cvss": "Especificación CVSS v3.1",
        "ref_owasp": "OWASP Cheat Sheet Series", "ref_program": "Política / scope del programa",
        "appendix_a": "Anexo A - Referencia de CVSS v3.1 Base Score",
        "appendix_a_text": "CVSS v3.1 Base Score combina métricas de explotabilidad (Vector de ataque, Complejidad del ataque, Privilegios requeridos, Interacción de usuario) y métricas de impacto (Confidencialidad, Integridad, Disponibilidad), ajustadas por el Alcance. Las puntuaciones se redondean hacia arriba a un decimal según la especificación de FIRST.",
        "appendix_b": "Anexo B - Copia del alcance y reglas",
        "appendix_c": "Anexo C - Checklist de evidencias",
        "evidence_checklist_text": "Adjunta la siguiente evidencia visual al enviar cada hallazgo a la plataforma del programa:",
        "status_draft": "Borrador", "status_verified": "Verificado", "status_reported": "Reportado",
        "status_accepted": "Aceptado", "status_rejected": "Rechazado", "status_duplicate": "Duplicado",
        "status_informative": "Informativo",
        "sev_critical": "Crítico", "sev_high": "Alto", "sev_medium": "Medio",
        "sev_low": "Bajo", "sev_info": "Informativo", "sev_none": "Ninguno",
        "src_ai": "Agente IA", "src_manual": "Manual",
        "dup_high": "Alto", "dup_medium": "Medio", "dup_low": "Bajo",
        "pages": "Página", "of": "de", "generated": "Generado con BugBounty AI",
        "finding": "Hallazgo", "count": "Cantidad", "share": "Proporción", "distribution": "Distribución por severidad",
        "max_cvss": "CVSS máximo", "avg_cvss": "CVSS medio", "total_findings": "Total de hallazgos",
        "summary_line": ("Este informe incluye {n} hallazgo(s) del programa {name} ({platform}). Distribución por "
                         "severidad: {critical} críticos, {high} altos, {medium} medios, {low} bajos y {info} "
                         "informativos. La puntuación CVSS v3.1 máxima es {max} y la media es {avg}. El riesgo "
                         "global del informe se clasifica como {overall}."),
        "summary_no_scores": "No hay puntuaciones CVSS numéricas; el riesgo global se deriva de las severidades asignadas.",
        "tl_dr": "Resumen ejecutivo",
        "trace_tool": "No se registraron herramientas para este hallazgo.",
    },
}


def _styles():
    base = getSampleStyleSheet()
    return {
        "cover_kicker": ParagraphStyle("RCoverKicker", parent=base["Normal"], fontName="Helvetica-Bold",
                                       fontSize=9, leading=12, textColor=TEAL, spaceAfter=8),
        "cover_title": ParagraphStyle("RCoverTitle", parent=base["Title"], fontName="Helvetica-Bold",
                                      fontSize=27, leading=33, textColor=NAVY, spaceAfter=6,
                                      alignment=TA_LEFT, splitLongWords=1),
        "cover_program": ParagraphStyle("RCoverProgram", parent=base["Normal"], fontName="Helvetica",
                                        fontSize=15, leading=20, textColor=SLATE, spaceAfter=4,
                                        splitLongWords=1),
        "title": ParagraphStyle("RTitle", parent=base["Title"], fontSize=25, leading=31,
                                textColor=NAVY, spaceAfter=6, splitLongWords=1),
        "subtitle": ParagraphStyle("RSub", parent=base["Normal"], fontSize=11, leading=15,
                                   textColor=MUTED, spaceAfter=4),
        "h1": ParagraphStyle("RH1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=17,
                             leading=21, textColor=NAVY, spaceBefore=6, spaceAfter=10, splitLongWords=1),
        "h2": ParagraphStyle("RH2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=12.5,
                             leading=16, textColor=NAVY, spaceBefore=12, spaceAfter=6, splitLongWords=1),
        "h3": ParagraphStyle("RH3", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=10.5,
                             leading=14, textColor=SLATE, spaceBefore=8, spaceAfter=4, splitLongWords=1),
        "body": ParagraphStyle("RBody", parent=base["Normal"], fontSize=9.8, leading=14.2,
                               textColor=colors.HexColor("#1e293b"), spaceAfter=5, splitLongWords=1),
        "body_bold": ParagraphStyle("RBodyB", parent=base["Normal"], fontName="Helvetica-Bold",
                                    fontSize=9.8, leading=14.2, textColor=NAVY, spaceAfter=3,
                                    splitLongWords=1),
        "small": ParagraphStyle("RSmall", parent=base["Normal"], fontSize=8.2, leading=11,
                                textColor=MUTED, splitLongWords=1),
        "caption": ParagraphStyle("RCaption", parent=base["Normal"], fontSize=8.2, leading=11,
                                  textColor=SLATE, alignment=TA_CENTER, spaceBefore=3, spaceAfter=8,
                                  splitLongWords=1),
        "code": ParagraphStyle("RCode", fontName="Courier", fontSize=8.2, leading=11,
                               textColor=colors.HexColor("#0f172a"),
                               backColor=colors.HexColor("#f1f5f9"),
                               borderColor=BORDER, borderWidth=0.5, borderPadding=5,
                               spaceBefore=3, spaceAfter=7, splitLongWords=1),
        "meta_key": ParagraphStyle("RMetaK", parent=base["Normal"], fontSize=8.8,
                                   textColor=MUTED, splitLongWords=1),
        "meta_val": ParagraphStyle("RMetaV", parent=base["Normal"], fontSize=8.8,
                                   textColor=colors.HexColor("#0f172a"), splitLongWords=1),
        "cell": ParagraphStyle("RCell", parent=base["Normal"], fontSize=8.6, leading=11.5,
                               textColor=colors.HexColor("#1e293b"), splitLongWords=1),
        "cell_head": ParagraphStyle("RCellH", parent=base["Normal"], fontName="Helvetica-Bold",
                                    fontSize=8, leading=10.5, textColor=colors.white, splitLongWords=1),
        "cell_key": ParagraphStyle("RCellK", parent=base["Normal"], fontSize=8.6, leading=11.5,
                                   textColor=MUTED, splitLongWords=1),
        "badge": ParagraphStyle("RBadge", parent=base["Normal"], fontName="Helvetica-Bold",
                                fontSize=8.5, leading=11, textColor=colors.white, alignment=TA_CENTER),
        "callout": ParagraphStyle("RCallout", parent=base["Normal"], fontSize=8.8, leading=12.2,
                                  textColor=colors.HexColor("#134e4a"), splitLongWords=1),
        "toc_item": ParagraphStyle("RToc", parent=base["Normal"], fontSize=9.5, leading=14,
                                   textColor=SLATE, splitLongWords=1),
    }


def _p(text, style):
    return Paragraph(html.escape(str(text or "")).replace("\n", "<br/>"), style)


def _code(text, style, limit=6000):
    return XPreformatted(html.escape(str(text or "")[:limit]), style)


def _sev_label(sev, L):
    return L.get(f"sev_{(sev or 'info').lower()}", str(sev or "info").title())


def _status_label(status, L):
    return L.get(f"status_{(status or 'draft').lower()}", str(status or "draft").title())


def _source_label(source, L):
    return L.get(f"src_{(source or 'manual').lower()}", str(source or "manual").title())


def _dup_label(risk, L):
    return L.get(f"dup_{(risk or '').lower()}", str(risk or "-"))


def _fmt_date(value):
    if not value:
        return "-"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(value)


def _badge_table(text, color, width=30 * mm, style=None):
    t = Table([[_p(text, style)]], colWidths=[width])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), color),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _meta_table(rows, S, key_width=40 * mm, val_width=130 * mm):
    data = [[_p(k, S["meta_key"]), _p(v, S["meta_val"])] for k, v in rows]
    t = Table(data, colWidths=[key_width, val_width])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _scans_for_findings(findings):
    """Collect traceability data for scans linked to the reported findings."""
    scan_ids = []
    for f in findings:
        sid = f.get("scan_id")
        if sid and sid not in scan_ids:
            scan_ids.append(sid)
    out = []
    for sid in scan_ids:
        scan = db.get("scans", sid)
        if not scan:
            continue
        steps = db.query("SELECT * FROM steps WHERE scan_id = ? ORDER BY idx", (sid,))
        tools_used, seen = [], set()
        for st in steps:
            if st.get("status") in ("done", "error", "manual") and st.get("tool") not in seen:
                seen.add(st.get("tool"))
                tools_used.append(st.get("tool"))
        try:
            phases = json.loads(scan.get("phases") or "[]")
        except (ValueError, TypeError):
            phases = []
        out.append({
            "id": sid,
            "objective": scan.get("objective") or "",
            "phases": phases,
            "plan_source": scan.get("plan_source") or "",
            "created_at": scan.get("created_at"),
            "status": scan.get("status"),
            "tools": tools_used,
        })
    return out


def _screenshot_path(shot):
    filename = shot.get("filename") or ""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        return None
    path = db.SCREENSHOTS_DIR / filename
    return path if path.exists() else None


def _image_flowable(path, max_width, max_height):
    with PILImage.open(path) as im:
        w, h = im.size
    if not w or not h:
        return None
    ratio = min(max_width / float(w), max_height / float(h), 1.0)
    img = RLImage(str(path), width=w * ratio, height=h * ratio)
    img.hAlign = "CENTER"
    return img


class NumberedCanvas(pdfcanvas.Canvas):
    """Two-pass canvas to print 'Page X of Y' in the footer."""

    def __init__(self, *args, **kwargs):
        self._program = kwargs.pop("program_name", "")
        self._meta_left = kwargs.pop("meta_left", "")
        self._meta_right = kwargs.pop("meta_right", "")
        super().__init__(*args, **kwargs)
        self._saved = []

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self._draw_chrome(total)
            super().showPage()
        super().save()

    def _draw_chrome(self, total):
        page = self.getPageNumber()
        w, h = A4
        self.saveState()
        if page > 1:
            self.setFillColor(NAVY)
            self.rect(0, h - 13 * mm, w, 13 * mm, fill=1, stroke=0)
            self.setFillColor(colors.white)
            self.setFont("Helvetica-Bold", 8.5)
            self.drawString(20 * mm, h - 8.6 * mm, self._meta_left[:90])
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#cbd5e1"))
            self.drawRightString(w - 20 * mm, h - 8.6 * mm, self._meta_right[:110])
            self.setStrokeColor(BORDER)
            self.setLineWidth(0.5)
            self.line(20 * mm, 22 * mm, w - 20 * mm, 22 * mm)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(MUTED)
        self.drawString(20 * mm, 15 * mm, self._meta_left or "BugBounty AI")
        self.drawRightString(w - 20 * mm, 15 * mm, f"Page {page} of {total}")
        self.setFillColor(colors.HexColor("#94a3b8"))
        self.setFont("Helvetica", 7)
        self.drawCentredString(w / 2, 15 * mm, "CONFIDENTIAL")
        self.restoreState()


def _severity_counts(findings):
    counts = {s: 0 for s in SEV_LIST}
    for f in findings:
        sev = (f.get("severity") or "info").lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
    return counts


def _overall_risk(findings, scores, L):
    if scores:
        sev = cvss.severity_of(max(scores))
        if sev == "none":
            return L["sev_info"], SEV_COLORS["info"]
        return _sev_label(sev, L), SEV_COLORS.get(sev, SEV_COLORS["info"])
    counts = _severity_counts(findings)
    for sev in SEV_LIST:
        if counts[sev]:
            return _sev_label(sev, L), SEV_COLORS[sev]
    return _sev_label("info", L), SEV_COLORS["info"]


def build_report(project: dict, findings: list, language: str = "en", narrative: str = ""):
    L = LABELS.get(language, LABELS["en"])
    S = _styles()
    settings = get_settings()
    findings = sorted(findings, key=lambda f: SEV_ORDER.get((f.get("severity") or "info").lower(), 9))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"report-{project['id']}-{language}-{stamp}.pdf"
    path = db.REPORTS_DIR / filename
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    researcher = settings.get("author") or ""
    platform = (project.get("platform") or "").title()
    counts = _severity_counts(findings)
    scores = []
    for f in findings:
        if f.get("cvss") is not None:
            try:
                scores.append(float(f["cvss"]))
            except (TypeError, ValueError):
                pass
    max_score = max(scores) if scores else None
    avg_score = round(sum(scores) / len(scores), 1) if scores else None
    max_str = f"{max_score:.1f}" if max_score is not None else "-"
    avg_str = f"{avg_score:.1f}" if avg_score is not None else "-"
    overall_label, overall_color = _overall_risk(findings, scores, L)
    scans = _scans_for_findings(findings)

    doc = SimpleDocTemplate(
        str(path), pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm, topMargin=22 * mm, bottomMargin=25 * mm,
        title=f"{L['report_title']} - {project['name']}",
        author=researcher or "BugBounty AI",
        subject=f"Security report for {project['name']}",
        creator="BugBounty AI",
    )
    story = []
    figure_no = [0]

    # ------------------------------------------------------------------ Cover
    story.append(Spacer(1, 18 * mm))
    story.append(_p(L["report_kicker"], S["cover_kicker"]))
    story.append(_p(L["report_title"], S["cover_title"]))
    story.append(_p(project.get("name", ""), S["cover_program"]))
    if project.get("description"):
        story.append(_p(project["description"], S["subtitle"]))
    story.append(Spacer(1, 5 * mm))
    rule = Table([[""]], colWidths=[60 * mm], rowHeights=[1.6 * mm])
    rule.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), TEAL)]))
    rule.hAlign = "LEFT"
    story.append(rule)
    story.append(Spacer(1, 8 * mm))

    meta_rows = [
        (L["program"], project.get("name", "")),
        (L["platform"], platform or "-"),
        (L["date"], now_str),
        (L["reference"], filename),
        (L["classification"], L["classification_value"]),
    ]
    if project.get("program_url"):
        meta_rows.append((L["program_url"], project["program_url"]))
    if researcher:
        meta_rows.append((L["researcher"], researcher))
    story.append(_meta_table(meta_rows, S, key_width=42 * mm, val_width=128 * mm))
    story.append(Spacer(1, 8 * mm))

    # Risk overview strip on the cover
    overview_cells = []
    for sev in ("critical", "high", "medium", "low", "info"):
        col = SEV_COLORS[sev]
        inner = Table([
            [_p(str(counts[sev]), ParagraphStyle("coverNum", fontName="Helvetica-Bold",
                                                 fontSize=20, leading=22, textColor=colors.white,
                                                 alignment=TA_CENTER))],
            [_p(_sev_label(sev, L).upper(), ParagraphStyle("coverLbl", fontName="Helvetica-Bold",
                                                           fontSize=7, leading=9, textColor=colors.white,
                                                           alignment=TA_CENTER))],
        ], colWidths=[30 * mm])
        inner.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), col),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 1), ("RIGHTPADDING", (0, 0), (-1, -1), 1),
        ]))
        overview_cells.append(inner)
    overview = Table([overview_cells], colWidths=[33.6 * mm] * 5)
    overview.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 1), ("RIGHTPADDING", (0, 0), (-1, -1), 1),
    ]))
    story.append(_p(L["risk_overview"].upper(), ParagraphStyle("ovT", parent=S["meta_key"],
                                                               fontName="Helvetica-Bold", fontSize=8,
                                                               textColor=MUTED)))
    story.append(Spacer(1, 1.5 * mm))
    story.append(overview)
    story.append(Spacer(1, 4 * mm))
    overall_box = Table([[
        _p(L["overall_risk"].upper(), ParagraphStyle("ovK", fontName="Helvetica-Bold", fontSize=8,
                                                     textColor=colors.white)),
        _p(overall_label.upper(), ParagraphStyle("ovV", fontName="Helvetica-Bold", fontSize=12,
                                                 textColor=colors.white, alignment=2)),
        _p(f"{L['max_cvss']}: {max_str}   |   {L['avg_cvss']}: {avg_str}", ParagraphStyle(
            "ovC", fontName="Helvetica", fontSize=8.5, textColor=colors.white, alignment=2)),
    ]], colWidths=[60 * mm, 40 * mm, 70 * mm])
    overall_box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), overall_color),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(overall_box)
    story.append(Spacer(1, 12 * mm))
    story.append(_p(L["confidential"], S["small"]))
    story.append(PageBreak())

    # ------------------------------------------------------ Executive summary
    story.append(_p(f"1. {L['summary']}", S["h1"]))
    # Human-written narrative (LLM) first, if provided; otherwise the factual one-liner.
    if narrative and narrative.strip():
        for para in re.split(r"\n\s*\n", narrative.strip()):
            para = para.strip()
            if para:
                story.append(_p(para, S["body"]))
                story.append(Spacer(1, 2 * mm))
    else:
        summary_text = L["summary_line"].format(
            n=len(findings), name=project.get("name", ""), platform=platform or "-",
            critical=counts["critical"], high=counts["high"], medium=counts["medium"],
            low=counts["low"], info=counts["info"], max=max_str, avg=avg_str, overall=overall_label)
        story.append(_p(summary_text, S["body"]))
    if not scores:
        story.append(_p(L["summary_no_scores"], S["small"]))
    story.append(Spacer(1, 3 * mm))

    # KPI row
    kpis = [
        (str(len(findings)), L["total_findings"]),
        (max_str, L["max_cvss"]),
        (avg_str, L["avg_cvss"]),
        (overall_label, L["overall_risk"]),
    ]
    kpi_table = Table([[
        Paragraph(f"<b>{html.escape(v)}</b>", ParagraphStyle(
            "kpiV", fontName="Helvetica-Bold", fontSize=14, leading=17, textColor=NAVY, alignment=TA_CENTER))
        for v, _ in kpis
    ], [
        _p(k, ParagraphStyle("kpiK", fontName="Helvetica", fontSize=7.5, leading=9.5,
                             textColor=MUTED, alignment=TA_CENTER)) for _, k in kpis
    ]], colWidths=[42.5 * mm] * 4)
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, 0), 8), ("BOTTOMPADDING", (0, 0), (-1, 0), 1),
        ("TOPPADDING", (0, 1), (-1, 1), 0), ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
    ]))
    story.append(kpi_table)
    story.append(Spacer(1, 5 * mm))

    story.append(_p(L["distribution"], S["h2"]))
    dist_rows = [[_p(L["severity"], S["cell_head"]), _p(L["count"], S["cell_head"]),
                  _p(L["share"], S["cell_head"]), _p("", S["cell_head"])]]
    total = max(len(findings), 1)
    for sev in SEV_LIST:
        share = 100.0 * counts[sev] / total
        bar_w = max(1.0, 68.0 * counts[sev] / total) * mm if counts[sev] else 0
        bar = Table([[""]], colWidths=[bar_w or 0.1 * mm], rowHeights=[3.4 * mm])
        bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SEV_COLORS[sev])]))
        dist_rows.append([
            _p(_sev_label(sev, L), S["cell"]), _p(str(counts[sev]), S["cell"]),
            _p(f"{share:.0f}%", S["cell"]), bar,
        ])
    dist = Table(dist_rows, colWidths=[42 * mm, 22 * mm, 24 * mm, 86 * mm])
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]
    for i, sev in enumerate(SEV_LIST, 1):
        style.append(("BACKGROUND", (0, i), (0, i), SEV_LIGHT[sev]))
    dist.setStyle(TableStyle(style))
    story.append(dist)

    story.append(Spacer(1, 5 * mm))
    story.append(_p(L["findings_count"], S["h2"]))
    if findings:
        header = [L["col_id"], L["col_title"], L["col_sev"], L["col_cvss"],
                  L["col_cwe"], L["col_status"], L["col_asset"]]
        rows = [[_p(h, S["cell_head"]) for h in header]]
        for i, f in enumerate(findings, 1):
            sev = (f.get("severity") or "info").lower()
            rows.append([
                _p(i, S["cell"]), _p(f.get("title", ""), S["cell"]),
                _p(_sev_label(sev, L), S["cell"]),
                _p(f"{f['cvss']:.1f}" if isinstance(f.get("cvss"), (int, float)) else
                   (f.get("cvss") if f.get("cvss") is not None else "-"), S["cell"]),
                _p(f.get("cwe") or "-", S["cell"]),
                _p(_status_label(f.get("status"), L), S["cell"]),
                _p(f.get("asset") or "-", S["cell"]),
            ])
        idx_table = Table(rows, colWidths=[7 * mm, 47 * mm, 18 * mm, 12 * mm, 19 * mm, 20 * mm, 47 * mm],
                          repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4),
        ]
        for i, f in enumerate(findings, 1):
            sev = (f.get("severity") or "info").lower()
            style.append(("BACKGROUND", (2, i), (2, i), SEV_LIGHT.get(sev, SEV_LIGHT["info"])))
        idx_table.setStyle(TableStyle(style))
        story.append(idx_table)
    else:
        story.append(_p(L["no_findings"], S["body"]))

    # ------------------------------------------------ Scope & methodology
    story.append(PageBreak())
    story.append(_p(f"2. {L['methodology']}", S["h1"]))
    story.append(_p(L["methodology_text"], S["body"]))
    story.append(_p(L["cvss_method"], S["body"]))
    story.append(_p(L["scope_note"], S["small"]))
    story.append(Spacer(1, 3 * mm))

    def scope_table(title, entries, empty_text):
        story.append(_p(title, S["h2"]))
        if not entries:
            story.append(_p(empty_text, S["body"]))
            return
        rows = [[_p("Tipo", S["cell_head"]), _p("Activo", S["cell_head"]), _p("Nota", S["cell_head"])]]
        for e in entries:
            if isinstance(e, str):
                e = {"type": "domain", "value": e, "note": ""}
            rows.append([_p(e.get("type", ""), S["cell"]), _p(e.get("value", ""), S["cell"]),
                         _p(e.get("note") or "-", S["cell"])])
        t = Table(rows, colWidths=[24 * mm, 94 * mm, 52 * mm], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(t)

    scope_table(L["in_scope"], project.get("in_scope") or [], L["none_defined"])
    scope_table(L["out_scope"], project.get("out_scope") or [], L["none_defined"])
    if project.get("rules"):
        story.append(_p(L["rules"], S["h2"]))
        story.append(_code(project["rules"], S["code"], limit=4000))

    story.append(_p(L["scan_trace"], S["h2"]))
    if scans:
        rows = [[_p(L["scan_id"], S["cell_head"]), _p(L["date"], S["cell_head"]),
                 _p(L["phases"], S["cell_head"]), _p(L["plan"], S["cell_head"]),
                 _p(L["tools_used"], S["cell_head"])]]
        for sc in scans:
            rows.append([
                _p(sc["id"], S["cell"]), _p(_fmt_date(sc["created_at"]), S["cell"]),
                _p(", ".join(sc["phases"]) or "-", S["cell"]),
                _p(_source_label("ai", L) if sc["plan_source"] == "ai" else "Built-in", S["cell"]),
                _p(", ".join(sc["tools"]) or L["trace_tool"], S["cell"]),
            ])
        t = Table(rows, colWidths=[24 * mm, 30 * mm, 32 * mm, 24 * mm, 60 * mm], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t)
    else:
        story.append(_p(L["no_scans"], S["body"]))

    # ------------------------------------------------------ Findings detail
    for i, f in enumerate(findings, 1):
        story.append(PageBreak())
        sev = (f.get("severity") or "info").lower()
        if sev not in SEV_COLORS:
            sev = "info"
        sev_color = SEV_COLORS[sev]
        sev_light = SEV_LIGHT[sev]

        title_style = ParagraphStyle("findingTitle", parent=S["h1"], fontSize=15.5, leading=19,
                                     spaceBefore=0, spaceAfter=0)
        badge_style = ParagraphStyle("findingBadge", parent=S["badge"], fontSize=9)
        title_tbl = Table(
            [[_p(f"{i}. {f.get('title', '')}", title_style),
              _badge_table(_sev_label(sev, L).upper(), sev_color, width=27 * mm, style=badge_style)]],
            colWidths=[137 * mm, 33 * mm])
        title_tbl.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (0, 0), 0), ("RIGHTPADDING", (1, 0), (1, 0), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ]))
        story.append(title_tbl)
        story.append(Spacer(1, 2 * mm))
        bar = Table([[""]], colWidths=[170 * mm], rowHeights=[1.2 * mm])
        bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), sev_color)]))
        story.append(bar)
        story.append(Spacer(1, 3 * mm))

        meta_rows = [(L["severity"], _sev_label(sev, L))]
        if f.get("cvss") is not None:
            try:
                meta_rows.append((L["cvss"], f"{float(f['cvss']):.1f} ({_sev_label(cvss.severity_of(f['cvss']), L)})"))
            except (TypeError, ValueError):
                meta_rows.append((L["cvss"], str(f["cvss"])))
        if f.get("cvss_vector"):
            meta_rows.append((L["cvss_vector"], f["cvss_vector"]))
        if f.get("cwe"):
            meta_rows.append((L["cwe"], f["cwe"]))
        if f.get("asset"):
            meta_rows.append((L["asset"], f["asset"]))
        if f.get("vuln_type"):
            meta_rows.append((L["type"], f["vuln_type"]))
        meta_rows.append((L["status"], _status_label(f.get("status"), L)))
        meta_rows.append((L["source"], _source_label(f.get("source"), L)))
        if f.get("dup_risk"):
            meta_rows.append((L["dup_risk"], f"{_dup_label(f.get('dup_risk'), L)}"
                              + (f" ({f['dup_score']}/100)" if f.get("dup_score") is not None else "")))
        if f.get("created_at"):
            meta_rows.append((L["created"], _fmt_date(f.get("created_at"))))
        if f.get("updated_at") and f.get("updated_at") != f.get("created_at"):
            meta_rows.append((L["updated"], _fmt_date(f.get("updated_at"))))
        story.append(_meta_table(meta_rows, S, key_width=40 * mm, val_width=130 * mm))

        # ---------------------------- CVSS calculation breakdown
        story.append(_p(L["cvss_calc"], S["h2"]))
        calc = None
        if f.get("cvss_vector"):
            calc = cvss.calculate(f["cvss_vector"], language if language in ("es", "en") else "es")
        if calc and calc.get("valid"):
            rows = [[_p(L["metric"], S["cell_head"]), _p(L["value"], S["cell_head"]),
                     _p(L["weight"], S["cell_head"])]]
            for m in calc["metrics"]:
                rows.append([
                    _p(f"{m['name']}", S["cell"]),
                    _p(f"{m['value']} - {m['label']}", S["cell"]),
                    _p(f"{m['weight']:.2f}", S["cell"]),
                ])
            mt = Table(rows, colWidths=[82 * mm, 60 * mm, 28 * mm], repeatRows=1)
            mt.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(mt)
            story.append(Spacer(1, 2.5 * mm))
            rows2 = [
                [_p(L["subscore"], S["cell_head"]), _p(L["value"], S["cell_head"])],
                [_p(L["iss"], S["cell"]), _p(f"{calc['iss']:.4f}", S["cell"])],
                [_p(L["impact_sub"], S["cell"]), _p(f"{calc['impact']:.4f}", S["cell"])],
                [_p(L["exploitability"], S["cell"]), _p(f"{calc['exploitability']:.4f}", S["cell"])],
                [_p(L["formula"], S["cell"]), _p(calc["formula"], S["cell"])],
                [_p(L["base_score"], S["body_bold"]),
                 Paragraph(f"<b>{calc['score']:.1f}</b>", ParagraphStyle(
                     "baseScore", parent=S["body_bold"], fontSize=11, textColor=sev_color))],
                [_p(L["rating"], S["body_bold"]),
                 Paragraph(f"<b>{_sev_label(calc['severity'], L).upper()}</b>", ParagraphStyle(
                     "rating", parent=S["body_bold"], textColor=sev_color))],
            ]
            st = Table(rows2, colWidths=[70 * mm, 100 * mm])
            st.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("BACKGROUND", (0, 1), (0, -1), LIGHT),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(st)
            story.append(_p(L["cvss_note"], S["small"]))
        elif f.get("cvss") is not None:
            box = Table([[
                _p(f"{float(f['cvss']):.1f}", ParagraphStyle("cvScore", fontName="Helvetica-Bold",
                                                              fontSize=22, leading=24, textColor=sev_color)),
                _p(f"{_sev_label(cvss.severity_of(f['cvss']), L).upper()}\n{L['score_manual']}",
                   ParagraphStyle("cvNote", parent=S["body"], textColor=SEV_COLORS.get(sev, MUTED))),
            ]], colWidths=[34 * mm, 136 * mm])
            box.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), sev_light),
                ("BOX", (0, 0), (-1, -1), 0.5, sev_color),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ]))
            story.append(box)
        else:
            story.append(_p(L["score_missing"], S["body"]))

        if f.get("description"):
            story.append(_p(L["description"], S["h2"]))
            story.append(_p(f["description"], S["body"]))
        if f.get("impact"):
            story.append(_p(L["impact"], S["h2"]))
            story.append(_p(f["impact"], S["body"]))

        repro = f.get("reproduction") or []
        if isinstance(repro, str):
            try:
                repro = json.loads(repro)
            except ValueError:
                repro = []
        if repro:
            story.append(_p(L["reproduction"], S["h2"]))
            for j, step in enumerate(repro, 1):
                if isinstance(step, str):
                    step = {"title": "", "detail": step, "command": ""}
                title = step.get("title") or f"{L['step']} {j}"
                step_flow = []
                if step.get("title") and not re.match(r"^(Paso|Step)\s+\d+", str(step.get("title")), re.I):
                    title_text = f"{L['step']} {j} - {step.get('title', '')}"
                else:
                    title_text = str(title)
                step_flow.append(Paragraph(f"<b>{html.escape(title_text)}</b>", ParagraphStyle(
                    f"stepT{j}", parent=S["body_bold"], spaceBefore=4, spaceAfter=2)))
                if step.get("detail"):
                    step_flow.append(_p(step["detail"], S["body"]))
                if step.get("command"):
                    step_flow.append(_code(step["command"], S["code"], limit=2000))
                if step.get("screenshot"):
                    cam = Table([[
                        _p(L["screenshot_required"].upper(), ParagraphStyle(
                            "camK", fontName="Helvetica-Bold", fontSize=7.2, leading=9,
                            textColor=colors.HexColor("#115e59"))),
                        _p(step["screenshot"], S["callout"]),
                    ]], colWidths=[33 * mm, 137 * mm])
                    cam.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#ecfdf5")),
                        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#99f6e4")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ]))
                    step_flow.append(cam)
                    step_flow.append(Spacer(1, 3 * mm))
                else:
                    step_flow.append(Spacer(1, 2 * mm))
                story.append(KeepTogether(step_flow))

        if f.get("evidence"):
            story.append(_p(L["evidence"], S["h2"]))
            story.append(_code(f["evidence"], S["code"], limit=6000))

        # ---------------------------- Visual evidence (screenshots)
        shots = f.get("screenshots") or []
        if isinstance(shots, str):
            try:
                shots = json.loads(shots)
            except ValueError:
                shots = []
        story.append(_p(L["visual_evidence"], S["h2"]))
        if not shots:
            story.append(_p(L["no_screenshots"], S["small"]))
        else:
            for idx, shot in enumerate(shots, 1):
                figure_no[0] += 1
                img_path = _screenshot_path(shot)
                caption_bits = [f"{L['figure']} {figure_no[0]}"]
                if shot.get("step"):
                    caption_bits.append(f"{L['step_ref']} {shot['step']}")
                if shot.get("caption"):
                    caption_bits.append(shot["caption"])
                caption = " - ".join(caption_bits)
                if img_path:
                    try:
                        img = _image_flowable(img_path, max_width=165 * mm, max_height=105 * mm)
                    except Exception:  # noqa: BLE001
                        img = None
                    if img is not None:
                        story.append(Spacer(1, 2 * mm))
                        story.append(KeepTogether([img, _p(caption, S["caption"])]))
                        continue
                story.append(_p(f"[{caption}] (image file not available)", S["small"]))

        if f.get("remediation"):
            story.append(_p(L["remediation"], S["h2"]))
            story.append(_p(f["remediation"], S["body"]))

        # ---------------------------- References
        refs = []
        cwe_num = re.search(r"(\d+)", str(f.get("cwe") or ""))
        if cwe_num:
            refs.append((f"{L['ref_cwe']}: {f.get('cwe')}",
                         f"https://cwe.mitre.org/data/definitions/{cwe_num.group(1)}.html"))
        refs.append((L["ref_cvss"], "https://www.first.org/cvss/v3-1/specification"))
        refs.append((L["ref_owasp"], "https://cheatsheetseries.owasp.org/"))
        if project.get("program_url"):
            refs.append((L["ref_program"], project["program_url"]))
        story.append(_p(L["references"], S["h2"]))
        link_style = ParagraphStyle("refLink", parent=S["body"], textColor=colors.HexColor("#1d4ed8"))
        for label, url in refs:
            story.append(Paragraph(
                f"- {html.escape(label)}: <link href=\"{html.escape(url, quote=True)}\">{html.escape(url)}</link>",
                link_style))

    # ---------------------------------------------------------- Appendices
    story.append(PageBreak())
    story.append(_p(L["appendix_a"], S["h1"]))
    story.append(_p(L["appendix_a_text"], S["body"]))
    scale_rows = [[_p(L["rating"], S["cell_head"]), _p(L["cvss"], S["cell_head"]),
                   _p(L["severity"], S["cell_head"])]]
    for sev in SEV_LIST:
        rng = {"critical": "9.0 - 10.0", "high": "7.0 - 8.9", "medium": "4.0 - 6.9",
               "low": "0.1 - 3.9", "info": "0.0"}[sev]
        scale_rows.append([_p(_sev_label(sev, L), S["cell"]), _p(rng, S["cell"]),
                           _badge_table(_sev_label(sev, L), SEV_COLORS[sev],
                                        style=S["badge"])])
    scale = Table(scale_rows, colWidths=[50 * mm, 45 * mm, 75 * mm])
    scale.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(Spacer(1, 2 * mm))
    story.append(scale)

    if project.get("rules") or project.get("in_scope") or project.get("out_scope"):
        story.append(_p(L["appendix_b"], S["h1"]))
        if project.get("in_scope"):
            story.append(_p(L["in_scope"], S["h3"]))
            for e in project["in_scope"]:
                story.append(_p(f"- [{e.get('type', '')}] {e.get('value', '')}"
                                + (f" ({e.get('note')})" if e.get("note") else ""), S["body"]))
        if project.get("out_scope"):
            story.append(_p(L["out_scope"], S["h3"]))
            for e in project["out_scope"]:
                story.append(_p(f"- [{e.get('type', '')}] {e.get('value', '')}"
                                + (f" ({e.get('note')})" if e.get("note") else ""), S["body"]))
        if project.get("rules"):
            story.append(_p(L["rules"], S["h3"]))
            story.append(_code(project["rules"], S["code"], limit=6000))

    # Evidence checklist appendix
    checklist_story = []
    for i, f in enumerate(findings, 1):
        shots = f.get("screenshots") or []
        if isinstance(shots, str):
            try:
                shots = json.loads(shots)
            except ValueError:
                shots = []
        repro = f.get("reproduction") or []
        if isinstance(repro, str):
            try:
                repro = json.loads(repro)
            except ValueError:
                repro = []
        hints = [str(s.get("screenshot")).strip() for s in repro
                 if isinstance(s, dict) and str(s.get("screenshot") or "").strip()]
        if hints or shots:
            checklist_story.append(_p(f"{i}. {f.get('title', '')}", S["h3"]))
            for hint in hints:
                checklist_story.append(_p(f"- [ ] {hint}", S["body"]))
            for shot in shots:
                checklist_story.append(_p(f"- [x] {L['figure']} - {shot.get('caption') or shot.get('filename')}",
                                          S["body"]))
    if checklist_story:
        story.append(PageBreak())
        story.append(_p(L["appendix_c"], S["h1"]))
        story.append(_p(L["evidence_checklist_text"], S["body"]))
        story.extend(checklist_story)

    story.append(Spacer(1, 8 * mm))
    story.append(_p(f"{L['generated']} - {now_str}", S["small"]))

    meta_left = f"{project.get('name', '')} - {L['report_title']}"
    meta_right = f"CONFIDENTIAL | {researcher or 'BugBounty AI'}"
    canvas_cls = _make_canvas(meta_left, meta_right)
    doc.build(story, canvasmaker=canvas_cls)
    return path


def _make_canvas(meta_left, meta_right):
    class _C(NumberedCanvas):
        def __init__(self, *args, **kwargs):
            kwargs["meta_left"] = meta_left
            kwargs["meta_right"] = meta_right
            super().__init__(*args, **kwargs)
    return _C
