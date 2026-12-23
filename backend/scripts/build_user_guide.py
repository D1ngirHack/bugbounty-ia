#!/usr/bin/env python3
"""Genera docs/Guia-Uso-BugBounty-AI.pdf (guía de uso paso a paso en español).

Uso:
    backend/.venv/bin/python backend/scripts/build_user_guide.py

El script usa las capturas reales de la aplicación guardadas en docs/guia-assets/
y las vistas previas del reporte de ejemplo. Si cambias la interfaz, vuelve a
capturar las pantallas en docs/guia-assets/ y ejecuta de nuevo este script.
"""
from __future__ import annotations

import re
from datetime import date
from html import escape
from pathlib import Path

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    HRFlowable,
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
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "docs" / "guia-assets"
OUTPUT = ROOT / "docs" / "Guia-Uso-BugBounty-AI.pdf"
HEADER = "BugBounty AI · Guía de uso paso a paso"  # top band of every page but the cover
RESOURCES_JSON = ROOT / "backend" / "app" / "data" / "resources.json"


def load_resources() -> dict:
    import json
    try:
        return json.loads(RESOURCES_JSON.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}

# --------------------------------------------------------------------------- palette
NAVY = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748b")
BORDER = colors.HexColor("#dbe2ea")
LIGHT = colors.HexColor("#f8fafc")
SOFT = colors.HexColor("#f1f5f9")
TEAL = colors.HexColor("#0f766e")
TEAL_LIGHT = colors.HexColor("#14b892")
TEAL_BG = colors.HexColor("#ecfdf5")
BLUE = colors.HexColor("#1d4ed8")
BLUE_BG = colors.HexColor("#eff6ff")
AMBER = colors.HexColor("#b45309")
AMBER_BG = colors.HexColor("#fffbeb")
RED = colors.HexColor("#b91c1c")
RED_BG = colors.HexColor("#fef2f2")
WHITE = colors.white
TEXT = colors.HexColor("#1e293b")

CONTENT_W = 174 * mm
BASE = A4[0] - 2 * 18 * mm

# --------------------------------------------------------------------------- fonts
FONT_DIRS = [
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/dejavu"),
    Path("/Library/Fonts"),
    Path("C:/Windows/Fonts"),
]


def _font_file(name: str) -> Path | None:
    for folder in FONT_DIRS:
        candidate = folder / name
        if candidate.exists():
            return candidate
    return None


def register_fonts() -> dict:
    files = {
        "reg": "DejaVuSans.ttf",
        "bold": "DejaVuSans-Bold.ttf",
        "italic": "DejaVuSans-Oblique.ttf",
        "bolditalic": "DejaVuSans-BoldOblique.ttf",
        "mono": "DejaVuSansMono.ttf",
        "monob": "DejaVuSansMono-Bold.ttf",
    }
    found = {key: _font_file(name) for key, name in files.items()}
    if all(found.values()):
        pdfmetrics.registerFont(TTFont("DVS", str(found["reg"])))
        pdfmetrics.registerFont(TTFont("DVS-B", str(found["bold"])))
        pdfmetrics.registerFont(TTFont("DVS-I", str(found["italic"])))
        pdfmetrics.registerFont(TTFont("DVS-BI", str(found["bolditalic"])))
        pdfmetrics.registerFont(TTFont("DVS-M", str(found["mono"])))
        pdfmetrics.registerFont(TTFont("DVS-MB", str(found["monob"])))
        pdfmetrics.registerFontFamily("DVS", normal="DVS", bold="DVS-B",
                                      italic="DVS-I", boldItalic="DVS-BI")
        return {"reg": "DVS", "bold": "DVS-B", "italic": "DVS-I", "bolditalic": "DVS-BI",
                "mono": "DVS-M", "monob": "DVS-MB"}
    return {"reg": "Helvetica", "bold": "Helvetica-Bold", "italic": "Helvetica-Oblique",
            "bolditalic": "Helvetica-BoldOblique", "mono": "Courier", "monob": "Courier-Bold"}


F = register_fonts()

# --------------------------------------------------------------------------- styles
S: dict[str, ParagraphStyle] = {}


def make_styles():
    S.update({
        "body": ParagraphStyle("Body", fontName=F["reg"], fontSize=9.6, leading=14.4,
                               textColor=TEXT, spaceAfter=5, splitLongWords=1),
        "body2": ParagraphStyle("Body2", fontName=F["reg"], fontSize=9.4, leading=14,
                                textColor=TEXT, spaceAfter=4, alignment=TA_LEFT, splitLongWords=1),
        "lead": ParagraphStyle("Lead", fontName=F["reg"], fontSize=11, leading=16.2,
                               textColor=SLATE, spaceAfter=7, splitLongWords=1),
        "small": ParagraphStyle("Small", fontName=F["reg"], fontSize=8.2, leading=11.4,
                                textColor=MUTED, spaceAfter=3, splitLongWords=1),
        "h1": ParagraphStyle("GH1", fontName=F["bold"], fontSize=20, leading=25,
                             textColor=NAVY, spaceBefore=0, spaceAfter=2, keepWithNext=1,
                             splitLongWords=1),
        "h2": ParagraphStyle("GH2", fontName=F["bold"], fontSize=12.2, leading=16,
                             textColor=NAVY, spaceBefore=11, spaceAfter=4, keepWithNext=1,
                             splitLongWords=1),
        "h3": ParagraphStyle("H3", fontName=F["bold"], fontSize=10.2, leading=13.5,
                             textColor=TEAL, spaceBefore=8, spaceAfter=3, keepWithNext=1,
                             splitLongWords=1),
        "bullet": ParagraphStyle("Bullet", fontName=F["reg"], fontSize=9.4, leading=13.8,
                                 textColor=TEXT, leftIndent=13, bulletIndent=1, spaceAfter=2.6,
                                 splitLongWords=1),
        "callout_title": ParagraphStyle("CalloutT", fontName=F["bold"], fontSize=8.2, leading=11,
                                        textColor=NAVY, spaceAfter=2),
        "callout_body": ParagraphStyle("CalloutB", fontName=F["reg"], fontSize=9, leading=13,
                                       textColor=TEXT, splitLongWords=1),
        "caption": ParagraphStyle("Caption", fontName=F["reg"], fontSize=8.1, leading=11.2,
                                  textColor=MUTED, alignment=TA_CENTER, spaceBefore=1.5,
                                  spaceAfter=2, splitLongWords=1),
        "th": ParagraphStyle("TH", fontName=F["bold"], fontSize=7.9, leading=10.4,
                             textColor=WHITE, splitLongWords=1),
        "td": ParagraphStyle("TD", fontName=F["reg"], fontSize=8.3, leading=11.6,
                             textColor=TEXT, splitLongWords=1),
        "td_b": ParagraphStyle("TDB", fontName=F["bold"], fontSize=8.3, leading=11.6,
                               textColor=NAVY, splitLongWords=1),
        "td_small": ParagraphStyle("TDS", fontName=F["reg"], fontSize=7.8, leading=10.8,
                                   textColor=TEXT, splitLongWords=1),
        "code": ParagraphStyle("Code", fontName=F["mono"], fontSize=7.7, leading=10.8,
                               textColor=colors.HexColor("#0f172a"), backColor=SOFT,
                               borderColor=BORDER, borderWidth=0.5, borderPadding=6,
                               spaceBefore=2, spaceAfter=7, splitLongWords=0),
        "toc0": ParagraphStyle("TOC0", fontName=F["reg"], fontSize=10, leading=17,
                               textColor=SLATE, leftIndent=0, firstLineIndent=0,
                               spaceBefore=1, spaceAfter=1),
        "toc_head": ParagraphStyle("TOCHead", fontName=F["bold"], fontSize=20, leading=25,
                                   textColor=NAVY, spaceAfter=4),
        "cover_title": ParagraphStyle("CoverTitle", fontName=F["bold"], fontSize=36, leading=41,
                                      textColor=NAVY, spaceAfter=4),
        "cover_sub": ParagraphStyle("CoverSub", fontName=F["reg"], fontSize=16.5, leading=22,
                                    textColor=SLATE, spaceAfter=6),
        "cover_kicker": ParagraphStyle("CoverKicker", fontName=F["bold"], fontSize=8.6, leading=12,
                                       textColor=TEAL, spaceAfter=10),
        "cover_body": ParagraphStyle("CoverBody", fontName=F["reg"], fontSize=10.3, leading=15.5,
                                     textColor=TEXT, spaceAfter=5, splitLongWords=1),
        "dark_title": ParagraphStyle("DarkTitle", fontName=F["bold"], fontSize=8, leading=11,
                                     textColor=colors.HexColor("#5eead4"), spaceAfter=3),
        "dark_h": ParagraphStyle("DarkH", fontName=F["bold"], fontSize=15, leading=19,
                                 textColor=WHITE, spaceAfter=2),
        "dark_p": ParagraphStyle("DarkP", fontName=F["reg"], fontSize=8.8, leading=12.6,
                                 textColor=colors.HexColor("#cbd5e1"), splitLongWords=1),
        "step_num": ParagraphStyle("StepNum", fontName=F["bold"], fontSize=12, leading=14,
                                   textColor=WHITE, alignment=TA_CENTER),
    })


make_styles()

LINK_COLOR = "#0f766e"
MONO = F["mono"]


# --------------------------------------------------------------------------- inline helpers
def _inline(text) -> str:
    raw = escape(str(text if text is not None else ""))
    raw = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", raw)
    raw = re.sub(
        r"`(.+?)`",
        lambda m: f'<font name="{MONO}" color="{LINK_COLOR}">{m.group(1)}</font>',
        raw,
    )
    return raw.replace("\n", "<br/>")


def P(text, style: str = "body") -> Paragraph:
    return Paragraph(_inline(text), S[style])


def bullets(items, mark: str = "•", style: str = "bullet") -> list:
    return [Paragraph(_inline(item), S[style], bulletText=mark) for item in items]


def checks(items) -> list:
    return bullets(items, mark="✓")


def callout(title: str, text: str, kind: str = "info") -> Table:
    palettes = {
        "info": (BLUE_BG, BLUE, BLUE),
        "tip": (TEAL_BG, TEAL_LIGHT, TEAL),
        "warn": (AMBER_BG, colors.HexColor("#f59e0b"), AMBER),
        "danger": (RED_BG, colors.HexColor("#ef4444"), RED),
        "dark": (NAVY, TEAL_LIGHT, TEAL_LIGHT),
    }
    bg, bar, title_color = palettes.get(kind, palettes["info"])
    body_color = colors.HexColor("#e2e8f0") if kind == "dark" else TEXT
    inner = [
        Paragraph(escape(title.upper()), ParagraphStyle(
            "ct", parent=S["callout_title"],
            textColor=colors.HexColor("#5eead4") if kind == "dark" else title_color)),
        Paragraph(_inline(text), ParagraphStyle("cb", parent=S["callout_body"], textColor=body_color)),
    ]
    table = Table([[inner]], colWidths=[BASE])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("LINEBEFORE", (0, 0), (0, -1), 3.2, bar),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0") if kind != "dark" else NAVY),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return table


def table(headers, rows, widths, font: str = "td", align_center: tuple = ()) -> Table:
    data = [[Paragraph(_inline(h), S["th"]) for h in headers]]
    for row in rows:
        cells = []
        for idx, cell in enumerate(row):
            if isinstance(cell, str) or cell is None:
                style = S[font]
                if idx in align_center:
                    style = ParagraphStyle(f"ac{idx}", parent=style, alignment=TA_CENTER)
                cells.append(Paragraph(_inline(cell), style))
            else:
                cells.append(cell)
        data.append(cells)
    tbl = Table(data, colWidths=widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    for r in range(1, len(data)):
        if r % 2 == 0:
            style.append(("BACKGROUND", (0, r), (-1, r), LIGHT))
    for c in align_center:
        style.append(("ALIGN", (c, 1), (c, -1), "CENTER"))
    tbl.setStyle(TableStyle(style))
    return tbl


def code(text: str) -> XPreformatted:
    return XPreformatted(str(text).strip("\n"), S["code"])


def H1(text: str) -> list:
    return [Paragraph(escape(text), S["h1"]),
            HRFlowable(width="100%", thickness=1.4, color=TEAL, spaceBefore=3, spaceAfter=8)]


def H2(text: str) -> Paragraph:
    return Paragraph(_inline(text), S["h2"])


def H3(text: str) -> Paragraph:
    return Paragraph(_inline(text), S["h3"])


FIG = [0]


def figure(key: str, caption: str, width_mm: float = 166, max_h_mm: float = 100) -> KeepTogether:
    path = ASSETS / key
    if not path.exists():
        # Graceful placeholder so a missing screenshot never breaks the build.
        FIG[0] += 1
        ph = Table([[Paragraph(f"<i>(captura pendiente: {_inline(key)})</i>", S["caption"])]],
                   colWidths=[width_mm * mm + 4 * mm], rowHeights=[22 * mm])
        ph.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), LIGHT if "LIGHT" in globals() else WHITE),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER), ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        ph.hAlign = "CENTER"
        cap = Paragraph(f"<b>Figura {FIG[0]}.</b> {_inline(caption)}", S["caption"])
        return KeepTogether([Spacer(1, 2.5 * mm), ph, cap, Spacer(1, 2.5 * mm)])
    with PILImage.open(path) as im:
        w, h = im.size
    target_w = width_mm * mm
    target_h = w and (h / w) * target_w
    max_h = max_h_mm * mm
    if target_h > max_h:
        target_h = max_h
        target_w = (w / h) * target_h
    img = RLImage(str(path), width=target_w, height=target_h)
    img.hAlign = "CENTER"
    FIG[0] += 1
    frame = Table([[img]], colWidths=[width_mm * mm + 4 * mm])
    frame.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), WHITE),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    frame.hAlign = "CENTER"
    cap = Paragraph(f"<b>Figura {FIG[0]}.</b> {_inline(caption)}", S["caption"])
    return KeepTogether([Spacer(1, 2.5 * mm), frame, cap, Spacer(1, 2.5 * mm)])


def figure_row(entries, caption: str, width_mm: float = 52) -> KeepTogether:
    """entries: list of (asset, subcaption)."""
    cells, labels = [], []
    for key, sub in entries:
        path = ASSETS / key
        with PILImage.open(path) as im:
            w, h = im.size
        tw = width_mm * mm
        th = (h / w) * tw
        max_h = 82 * mm
        if th > max_h:
            th = max_h
            tw = (w / h) * th
        img = RLImage(str(path), width=tw, height=th)
        img.hAlign = "CENTER"
        frame = Table([[img]], colWidths=[width_mm * mm + 2 * mm])
        frame.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), WHITE),
            ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        cells.append(frame)
        labels.append(Paragraph(escape(sub), S["caption"]))
    FIG[0] += 1
    row = Table([cells, labels], colWidths=[BASE / len(entries)] * len(entries))
    row.setStyle(TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, 0), "BOTTOM"),
        ("VALIGN", (0, 1), (-1, 1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 2),
        ("RIGHTPADDING", (0, 0), (-1, -1), 2),
        ("TOPPADDING", (0, 0), (-1, -1), 1),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
    ]))
    cap = Paragraph(f"<b>Figura {FIG[0]}.</b> {_inline(caption)}", S["caption"])
    return KeepTogether([Spacer(1, 2 * mm), row, Spacer(1, 1 * mm), cap, Spacer(1, 2.5 * mm)])


def divider() -> Spacer:
    return Spacer(1, 2 * mm)


# --------------------------------------------------------------------------- document / canvas
class GuideDoc(SimpleDocTemplate):
    def __init__(self, filename: str):
        super().__init__(
            filename, pagesize=A4,
            leftMargin=18 * mm, rightMargin=18 * mm,
            topMargin=24 * mm, bottomMargin=22 * mm,
            title="BugBounty AI — Guía de uso paso a paso",
            author="BugBounty AI",
            subject="Manual de usuario: scope, recon, hallazgos, capturas, CVSS y reportes PDF",
            creator="BugBounty AI",
        )
        self.sections: dict[int, str] = {}
        self.current_section = "Contenido"

    def beforeDocument(self):
        self.sections.clear()
        self.current_section = "Contenido"

    def afterFlowable(self, flowable):
        if not isinstance(flowable, Paragraph):
            return
        name = flowable.style.name
        text = flowable.getPlainText()
        if name == "GH1":
            self.current_section = text
            self.sections[self.page] = text
            self.notify("TOCEntry", (0, text, self.page))
        elif name == "GH2":
            self.sections.setdefault(self.page, self.current_section)


class NumberedCanvas(pdfcanvas.Canvas):
    def __init__(self, *args, **kwargs):
        self._sections = kwargs.pop("sections", {})
        super().__init__(*args, **kwargs)
        self._saved_states = []

    def showPage(self):
        self._saved_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_states)
        for state in self._saved_states:
            self.__dict__.update(state)
            self._draw_chrome(self.getPageNumber(), total)
            super().showPage()
        super().save()

    def _section_for(self, page: int) -> str:
        candidates = [p for p in self._sections if p <= page]
        if not candidates:
            return "Contenido"
        return self._sections[max(candidates)]

    def _draw_chrome(self, page: int, total: int):
        w, h = A4
        self.saveState()
        if page == 1:
            # Decorative bands on the cover only (outside the content frame).
            self.setFillColor(TEAL)
            self.rect(0, h - 5 * mm, w, 5 * mm, fill=1, stroke=0)
            self.setFillColor(NAVY)
            self.rect(0, h - 8 * mm, w, 3 * mm, fill=1, stroke=0)
            self.rect(0, 0, w, 4 * mm, fill=1, stroke=0)
            self.setFont(F["reg"], 7)
            self.setFillColor(MUTED)
            self.drawCentredString(w / 2, 8.5 * mm,
                                   "Documento de uso educativo — trabaja solo en programas autorizados y dentro del alcance")
        else:
            # Header band
            self.setFillColor(NAVY)
            self.rect(0, h - 12 * mm, w, 12 * mm, fill=1, stroke=0)
            self.setFillColor(TEAL_LIGHT)
            self.rect(0, h - 12.8 * mm, w, 0.8 * mm, fill=1, stroke=0)
            self.setFillColor(WHITE)
            self.setFont(F["bold"], 8.2)
            self.drawString(18 * mm, h - 7.8 * mm, HEADER)
            self.setFont(F["reg"], 7.8)
            self.setFillColor(colors.HexColor("#cbd5e1"))
            self.drawRightString(w - 18 * mm, h - 7.8 * mm, self._section_for(page)[:78])
            # Footer
            self.setStrokeColor(BORDER)
            self.setLineWidth(0.5)
            self.line(18 * mm, 15.5 * mm, w - 18 * mm, 15.5 * mm)
            self.setFont(F["reg"], 7.4)
            self.setFillColor(MUTED)
            self.drawString(18 * mm, 10.5 * mm, "BugBounty AI · v1.3.0 · Diciembre 2026")
            self.drawCentredString(w / 2, 10.5 * mm, "Solo para programas autorizados")
            self.setFont(F["bold"], 7.4)
            self.setFillColor(NAVY)
            self.drawRightString(w - 18 * mm, 10.5 * mm, f"Página {page} de {total}")
        self.restoreState()


# --------------------------------------------------------------------------- cover
def cover() -> list:
    story = []
    story.append(Spacer(1, 4 * mm))
    story.append(P("MANUAL DE USUARIO · GUÍA PRÁCTICA", "cover_kicker"))
    story.append(P("BugBounty AI", "cover_title"))
    story.append(P("Guía de uso paso a paso:\ndel scope al reporte profesional", "cover_sub"))
    rule = Table([[""]], colWidths=[58 * mm], rowHeights=[1.8 * mm])
    rule.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), TEAL)]))
    rule.hAlign = "LEFT"
    story.append(rule)
    story.append(Spacer(1, 6 * mm))
    story.append(P(
        "Esta guía explica, pantalla por pantalla, cómo utilizar BugBounty AI para gestionar "
        "programas de bug bounty y divulgación de vulnerabilidades (VDP): crear el proyecto, "
        "definir un scope estricto, buscar vulnerabilidades con reconocimiento asistido por IA "
        "o revisión manual, documentar hallazgos con capturas de pantalla, calcular su severidad "
        "con CVSS v3.1 y generar un reporte PDF profesional listo para enviar a la plataforma.",
        "cover_body"))
    story.append(Spacer(1, 3 * mm))
    learn = [
        "Configurar la plataforma en Windows o Linux (Kali recomendado para el modo automático).",
        "Crear el proyecto y pegar el scope y las reglas tal como los publica el programa.",
        "Usar Escaneos IA, Metodología y checklists OWASP WSTG para buscar vulnerabilidades.",
        "Documentar hallazgos con guía de reproducción paso a paso, capturas y CVSS v3.1.",
        "Generar y enviar el reporte PDF profesional a la plataforma del programa.",
        "Aplicar el flujo completo al caso real The Hackers Labs — VDP (Secur0).",
    ]
    story.append(callout("Lo que aprenderás", "\n".join(f"• {x}" for x in learn), "tip"))
    story.append(Spacer(1, 5 * mm))
    case = Table([[ [
        Paragraph("CASO PRÁCTICO REAL INCLUIDO", S["dark_title"]),
        Paragraph("The Hackers Labs — VDP en Secur0", S["dark_h"]),
        Paragraph("Programa de divulgación de vulnerabilidades sin recompensa económica, con "
                  "Safe Harbor, NDA y divulgación coordinada (90 días). Scope: repositorio "
                  "GitHub <b>TheHackersLabs-Academy</b> (revisión de código, no escaneo de red).",
                  S["dark_p"]),
        Spacer(1, 2 * mm),
        Paragraph('<font name="%s" color="#5eead4">https://app.secur0.com/programs/vdp/'
                  'The%%20Hackers%%20Labs#details</font>' % MONO, S["dark_p"]),
    ] ]], colWidths=[BASE])
    case.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("BOX", (0, 0), (-1, -1), 0.5, NAVY),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(case)
    story.append(Spacer(1, 5 * mm))
    story.append(table(
        ["Documento", "Aplicación", "Ámbito"],
        [["Guía de uso completa (v1.3.0)", "BugBounty AI — backend FastAPI + frontend React/Vite",
          "Windows y Linux · Kali recomendado"],
         ["Diciembre 2026", "Datos y capturas reales de la aplicación", "Solo programas autorizados"]],
        [48 * mm, 76 * mm, 50 * mm]))
    story.append(Spacer(1, 4 * mm))
    story.append(callout(
        "Aviso importante",
        "Trabaja únicamente en programas que autoricen expresamente tus pruebas y respeta el "
        "alcance, las exclusiones y las reglas de cada programa. La plataforma bloquea objetivos "
        "fuera de scope, pero la responsabilidad legal y ética es siempre del investigador.",
        "danger"))
    story.append(PageBreak())
    return story


# --------------------------------------------------------------------------- TOC
def toc_page() -> list:
    toc = TableOfContents()
    toc.levelStyles = [S["toc0"]]
    toc.dotsMinLevel = 0
    story = [Paragraph("Contenido", S["toc_head"]),
             HRFlowable(width="100%", thickness=1.4, color=TEAL, spaceBefore=2, spaceAfter=8),
             Spacer(1, 1 * mm), toc, Spacer(1, 6 * mm)]
    story.append(callout(
        "Cómo leer esta guía",
        "Las **figuras** son capturas reales de la aplicación. Los bloques con fondo gris contienen "
        "comandos o textos para copiar y pegar. Los recuadros de color resaltan consejos (verde), "
        "avisos (ámbar) y acciones prohibidas o peligrosas (rojo). Los hallazgos marcados como "
        "**«EJEMPLO de guía»** en las capturas son datos demostrativos creados solo para ilustrar "
        "el flujo de trabajo y pertenecen a **Example Corp**, un programa ficticio.",
        "info"))
    story.append(PageBreak())
    return story


# --------------------------------------------------------------------------- sections
def sec_1() -> list:
    s = list(H1("1. Introducción y puesta en marcha"))
    s.append(P(
        "BugBounty AI es una aplicación local que reúne en un solo lugar todo el ciclo de un "
        "programa de bug bounty o VDP: gestión del programa y su scope, reconocimiento y escaneo "
        "asistidos por IA, metodología de pruebas manuales, registro de hallazgos con evidencia "
        "visual, cálculo de severidad CVSS v3.1 y generación de reportes PDF profesionales.", "lead"))

    s.append(H2("1.1 Qué hace la plataforma"))
    s.extend(bullets([
        "**Proyectos por programa:** cada programa autorizado tiene su propio proyecto con scope, "
        "reglas, escaneos, hallazgos y reportes.",
        "**Motor de scope estricto:** valida cada comando y objetivo antes de ejecutarlo. Las "
        "exclusiones (out of scope) siempre ganan; lo que no está incluido se bloquea.",
        "**Escaneos híbridos con IA:** planifica fases de reconocimiento, usa las herramientas "
        "instaladas en tu sistema (Kali Linux) dentro del scope y, si falta una herramienta, genera "
        "una guía manual paso a paso.",
        "**Metodología integrada:** hipótesis de ataque, checklists OWASP WSTG con comandos y "
        "pivoting acotado tras cada escaneo (máximo 2 rondas de 8 pasos).",
        "**Hallazgos con evidencia:** guía de reproducción en español que indica en cada paso qué "
        "captura de pantalla tomar, galería de capturas incrustadas en el PDF y cálculo CVSS v3.1.",
        "**Reportes PDF profesionales:** portada, resumen ejecutivo, distribución de severidades, "
        "alcance, metodología, índice, detalle con desglose CVSS, pasos, capturas, impacto, "
        "remediación, referencias, trazabilidad y anexos.",
    ]))

    s.append(H2("1.2 Requisitos"))
    s.append(table(
        ["Componente", "Requisito", "Notas"],
        [["Sistema operativo", "Windows 10/11, Linux o macOS",
          "Para el modo automático con herramientas de recon se recomienda **Kali Linux** (o WSL2 "
          "en Windows)."],
         ["Python", "3.11 o superior", "Backend y generador de PDF (FastAPI, ReportLab, Pillow)."],
         ["Node.js", "18 o superior (solo para compilar el frontend)",
          "Si usas el build ya compilado (`frontend/dist`), el backend sirve la app completa."],
         ["Navegador", "Chrome, Edge, Firefox o Safari actualizados", "Interfaz web local."],
         ["Herramientas de recon", "Opcionales: modo automático",
          "subfinder, httpx, nuclei, katana, dalfox, gau, nmap, nikto… En esta instalación hay "
          "22/22 detectadas (varias en `~/.local/bin`)."],
         ["Proveedor de IA", "Opcional: OpenAI, Anthropic u Ollama local",
          "Ollama es gratis y sin API key: ejecuta cualquier modelo del catálogo, p. ej. Qwen "
          "(sección 4.2). Sin IA la app funciona con metodología integrada, planes deterministas y "
          "guías fallback."]],
        [31 * mm, 48 * mm, 95 * mm]))

    s.append(H2("1.3 Instalación y arranque"))
    s.append(P("Abre una terminal en la carpeta raíz del proyecto y prepara el backend:", "body"))
    s.append(code("""
# Backend (Linux / macOS)
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Backend (Windows PowerShell)
cd backend
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
"""))
    s.append(P("El frontend puede ejecutarse en modo desarrollo o servirse ya compilado desde el backend:", "body"))
    s.append(code("""
# Modo desarrollo (dos procesos)
cd frontend
npm install
npm run dev          # abre http://localhost:5173 (proxy /api al backend del puerto 8000)

# Modo producción / uso diario (un solo proceso)
cd frontend
npm run build        # genera frontend/dist
# Reinicia el backend y abre http://localhost:8000
"""))
    s.append(callout(
        "Dónde se guardan tus datos",
        "Todo es local: la base de datos SQLite está en `backend/data/app.db`, los reportes PDF en "
        "`backend/data/reports/` y las capturas de pantalla en `backend/data/screenshots/`. "
        "La guía que estás leyendo se sirve en `http://localhost:8000/api/user-guide.pdf` y también "
        "está en `docs/Guia-Uso-BugBounty-AI.pdf`. Para hacer copia de seguridad, copia la carpeta "
        "`backend/data/`.", "info"))
    s.append(P(
        "En el menú lateral de la aplicación encontrarás **📘 Guía de uso (PDF)**, que abre este "
        "mismo documento. La versión de la app y los endpoints se pueden comprobar en "
        "`http://localhost:8000/api/health`.", "body"))

    s.append(H2("1.4 Con IA y sin IA"))
    s.append(table(
        ["Modo", "Qué aporta", "Qué ocurre si no lo configuras"],
        [["Sin IA (por defecto)", "Metodología integrada, checklists OWASP, planes deterministas, "
          "guías de reproducción fallback con indicaciones de captura y parser heurístico de scope.",
          "La app sigue siendo plenamente funcional."],
         ["Con IA (OpenAI / Anthropic / Ollama)", "Planificación inteligente del escaneo, análisis de "
          "resultados, triaje de hipótesis, evaluación de duplicados y guías de reproducción "
          "redactadas y ampliadas por el modelo.",
          "Se configura en **Ajustes** (sección 4). Si falla la llamada, se usa el fallback."]],
        [36 * mm, 84 * mm, 54 * mm]))
    s.append(PageBreak())
    return s


def sec_2() -> list:
    s = list(H1("2. Conceptos clave y flujo de trabajo"))
    s.append(P(
        "Antes de tocar la aplicación conviene tener claros cinco conceptos que aparecen en todas "
        "las pantallas.", "lead"))

    s.append(H2("2.1 Programa autorizado, bug bounty y VDP"))
    s.append(P(
        "Un **programa de bug bounty** autoriza a investigadores externos a buscar vulnerabilidades "
        "en activos concretos a cambio de una recompensa económica. Un **VDP (Vulnerability "
        "Disclosure Program)** es lo mismo pero sin recompensa: autoriza la divulgación responsable "
        "bajo unas reglas (Safe Harbor, confidencialidad, plazos de remediación). En ambos casos, "
        "la autorización solo cubre lo que el programa define como **in scope**.", "body"))
    s.append(callout(
        "Regla de oro",
        "Si un activo no está explícitamente incluido en el scope, no se prueba. Si está incluido "
        "pero aparece en las exclusiones, tampoco se prueba: **las exclusiones siempre ganan**.", "danger"))

    s.append(H2("2.2 Scope: tipos de activo"))
    s.append(table(
        ["Tipo en la app", "Ejemplo", "Qué autoriza"],
        [["Dominio", "`example.com`", "Ese dominio exacto (incluye subdominios si el programa lo indica)."],
         ["Wildcard", "`*.example.com`", "El dominio raíz y todos sus subdominios."],
         ["URL", "`https://api.example.com/v1`", "Ese esquema, host y ruta base."],
         ["IP", "`203.0.113.10`", "Una dirección IP concreta (IPv4 o IPv6)."],
         ["Rango CIDR", "`203.0.113.0/24`", "El rango de direcciones indicado."],
         ["Otro activo", "Repositorio GitHub, app móvil, binario…", "Se documenta en el scope y en el PDF, pero "
          "**no autoriza escaneo de red** sobre su host."]],
        [27 * mm, 53 * mm, 94 * mm]))
    s.append(P(
        "Los repositorios de código (GitHub, GitLab, Bitbucket, Codeberg) se clasifican "
        "automáticamente como **Otro activo** al importar el scope. Esto evita un error peligroso: "
        "que la app interprete `github.com/org/repo` como un dominio a escanear. Un repositorio se "
        "revisa con revisión de código y herramientas locales, nunca atacando la infraestructura de "
        "GitHub.", "body"))

    s.append(H2("2.3 Reglas del programa"))
    s.append(P(
        "Además del scope, cada programa publica reglas: tipos de vulnerabilidad aceptados y "
        "excluidos, acciones prohibidas, límites de tasa, requisitos de identificación, cuentas de "
        "prueba, plazos de divulgación y confidencialidad. Pega estas reglas en la pestaña "
        "**Scope → Reglas del programa** para tenerlas siempre a mano y para que la IA las reciba "
        "al planificar.", "body"))

    s.append(H2("2.4 Evidencia: capturas y CVSS"))
    s.extend(bullets([
        "**Evidencia visual:** una captura de pantalla por cada paso relevante. Debe verse la URL, "
        "la entrada o payload, la respuesta/resultado y una referencia de cuenta o fecha. Sin "
        "capturas claras, el triage suele rechazar o pedir información.",
        "**CVSS v3.1:** puntuación estándar (0.0 a 10.0) que combina explotabilidad e impacto. En la "
        "app lo calculas con la calculadora integrada y el PDF muestra todo el desglose.",
        "**CWE:** identificador del tipo de debilidad (p. ej. CWE-79 XSS, CWE-798 credenciales "
        "hardcodeadas, CWE-639 IDOR). Ayuda al triage a clasificar el hallazgo.",
    ]))

    s.append(H2("2.5 Flujo de trabajo en seis pasos"))
    s.append(table(
        ["#", "Paso", "Dónde en la app", "Resultado"],
        [["1", "Crear el proyecto del programa", "Proyectos → ＋ Nuevo proyecto", "Proyecto vacío con su URL e idioma."],
         ["2", "Pegar scope y reglas", "Proyecto → 🎯 Scope", "Activos in/out y reglas guardadas."],
         ["3", "Configurar IA y herramientas", "Ajustes (menú lateral)", "Proveedor de IA y modo híbrido."],
         ["4", "Buscar vulnerabilidades", "🤖 Escaneos IA · 🧭 Metodología · revisión manual",
          "Hallazgos o hipótesis verificadas."],
         ["5", "Documentar hallazgos", "🐞 Vulnerabilidades → ＋ Añadir manual",
          "Guía paso a paso, capturas y CVSS."],
         ["6", "Generar y enviar el PDF", "📄 Reportes PDF → Generar PDF",
          "Informe profesional para la plataforma."]],
        [7 * mm, 42 * mm, 61 * mm, 64 * mm], align_center=(0,)))
    s.append(PageBreak())
    return s


def sec_3() -> list:
    s = list(H1("3. Tour de la interfaz"))
    s.append(P(
        "La aplicación tiene una barra lateral fija y un área de trabajo. Al abrirla por primera vez "
        "verás la lista de proyectos.", "lead"))
    s.append(table(
        ["Zona", "Elemento", "Para qué sirve"],
        [["Barra lateral", "🗂️ Proyectos", "Lista de programas y botón para crear uno nuevo."],
         ["Barra lateral", "⚙️ Ajustes", "Proveedor de IA, ejecución de herramientas y handle del investigador."],
         ["Barra lateral", "📘 Guía de uso (PDF)", "Descarga esta guía desde `/api/user-guide.pdf`."],
         ["Proyecto", "🎯 Scope", "Importar y editar activos in/out, reglas, idioma, URL y probar el scope."],
         ["Proyecto", "🤖 Escaneos IA", "Lanzar escaneos por fases, revisar pasos y pegar resultados manuales."],
         ["Proyecto", "🧭 Metodología", "Hipótesis de ataque y checklists OWASP WSTG con comandos."],
         ["Proyecto", "🐞 Vulnerabilidades", "Hallazgos, guías de reproducción, capturas, CVSS y duplicados."],
         ["Proyecto", "📄 Reportes PDF", "Seleccionar hallazgos, generar el PDF y descargar reportes."]],
        [23 * mm, 35 * mm, 116 * mm]))
    s.append(figure("01-dashboard.png",
                    "Pantalla de Proyectos. Cada tarjeta resume el programa con su plataforma, activos "
                    "in-scope, número de hallazgos y de escaneos. El botón «＋ Nuevo proyecto» abre el "
                    "formulario de creación.", 164, 100))
    s.append(P(
        "Dentro de un proyecto, la cabecera muestra el nombre, la plataforma, la URL del programa y "
        "el botón de eliminar. Debajo están las cinco pestañas de trabajo. La pestaña activa se "
        "marca con una línea verde.", "body"))
    s.append(PageBreak())
    return s


def sec_4() -> list:
    s = list(H1("4. Configuración inicial: Ajustes"))
    s.append(P(
        "Antes de crear el proyecto, entra en **⚙️ Ajustes** en el menú lateral. Puedes cambiar "
        "estos valores en cualquier momento; la configuración se guarda en la base de datos local.", "lead"))
    s.append(figure("14-settings.png",
                    "Pantalla de Ajustes. Arriba, el proveedor de IA; en medio, la ejecución híbrida de "
                    "herramientas y el handle del investigador; abajo, el inventario de herramientas detectadas.", 164, 100))
    s.append(H2("4.1 Proveedor de IA"))
    s.append(P(
        "Hay **seis** proveedores, en tres familias: por **API key** (OpenAI, Anthropic, Ollama) y "
        "por **suscripción vía CLI** (Claude, Codex y Gemini, que reutilizan la sesión que ya tienes "
        "en tu equipo, sin API key ni coste por token). Elige uno y pulsa **🔌 Probar conexión**.", "body"))
    s.extend(bullets([
        "**OpenAI (GPT):** introduce tu API key y el modelo (por defecto `gpt-4o-mini`).",
        "**Anthropic (Claude):** introduce tu API key y el modelo de Claude.",
        "**Ollama (local):** privado y gratuito, sin API key. Ejecuta modelos del catálogo de "
        "Ollama (Qwen, Llama, Gemma, Mistral, DeepSeek…) en tu propio equipo. La **Base URL** "
        "por defecto es `http://localhost:11434` (sin `/v1`: la app usa `/api/chat`).",
        "**Claude · suscripción (CLI), Codex · ChatGPT (CLI), Gemini · suscripción (CLI):** usan los "
        "CLI `claude`, `codex` y `gemini` ya instalados y con tu sesión iniciada (ver 4.3). No piden "
        "API key.",
        "Pulsa **🔌 Probar conexión** para verificar que la clave, el modelo, la URL o el comando "
        "funcionan antes de depender de la IA.",
    ]))
    s.append(callout(
        "Sin IA no pasa nada",
        "Si no configuras IA, la aplicación utiliza la metodología integrada de bug bounty, el "
        "parser heurístico de scope, planes deterministas de escaneo y guías fallback con "
        "instrucciones de captura. La IA mejora la redacción y el triaje, pero no es obligatoria.", "tip"))

    s.append(H2("4.2 Lanzar Ollama con Qwen o cualquier modelo gratuito"))
    s.append(P(
        "Ollama es un servidor local de modelos de lenguaje: se instala una vez, se descarga el "
        "modelo que quieras del catálogo gratuito **https://ollama.com/library** y la app se conecta "
        "a él como si fuera cualquier otro proveedor. No necesitas API key ni tarjeta. En esta "
        "versión de la interfaz, al elegir **Ollama (local)** aparece una ayuda con los comandos y "
        "el botón **🔍 Detectar modelos instalados**, que consulta tu Ollama y muestra los modelos "
        "disponibles para seleccionarlos con un clic.", "body"))
    s.append(figure("16-settings-ollama.png",
                    "Ajustes con el proveedor Ollama (local) seleccionado: botón «Detectar modelos "
                    "instalados», lista de modelos encontrados en tu Ollama y ayuda con los comandos "
                    "para lanzar Ollama con Qwen o cualquier modelo gratuito.", 164, 100))

    s.append(H3("Paso a paso (Linux / Kali; en Windows y macOS los comandos son iguales en PowerShell)"))
    s.append(table(
        ["Paso", "Qué hacer", "Comando / dónde"],
        [["1. Instalar Ollama", "En Linux/Kali se instala con el script oficial (crea el usuario y el "
          "servicio del sistema). En Windows y macOS descarga el instalador de la web.",
          "`curl -fsSL https://ollama.com/install.sh | sh` · `https://ollama.com/download`"],
         ["2. Arrancar el servicio", "Tras instalar queda activo como servicio. Si no lo está (o quieres "
          "lanzarlo a mano en otra terminal), ejecuta `ollama serve`. Comprueba que responde.",
          "`ollama serve` · `curl http://localhost:11434/api/tags`"],
         ["3. Descargar Qwen", "Elige el tamaño según tu equipo (tabla siguiente). El primer comando "
          "descarga el modelo; `ollama list` muestra los modelos instalados y su nombre exacto.",
          "`ollama pull qwen3.5:4b` · `ollama list`"],
         ["4. Probar en terminal (opcional)", "Lanza una pregunta rápida para confirmar que el modelo "
          "funciona antes de usarlo desde la app.",
          "`ollama run qwen3.5:4b \"hola\"`"],
         ["5. Configurar Ajustes", "Elige **Ollama (local)**, Base URL `http://localhost:11434` (sin "
          "`/v1`), escribe el nombre exacto del modelo de `ollama list` (o pulsa **🔍 Detectar modelos "
          "instalados** y haz clic en el modelo) y pulsa **🔌 Probar conexión**.",
          "Ajustes → 🧠 Proveedor de IA"]],
        [37 * mm, 79 * mm, 58 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(P("Comandos completos para copiar y pegar:", "body2"))
    s.append(code("""
# ---- 1) Instalar y arrancar Ollama (Linux / Kali) ----
curl -fsSL https://ollama.com/install.sh | sh
ollama serve                                       # solo si el servicio no está activo
curl http://localhost:11434/api/tags               # debe devolver JSON con "models"

# ---- 2) Descargar Qwen (elige el tamaño según tu equipo) ----
ollama pull qwen3.5:4b        # ~3,5 GB  · recomendado en CPU con 8-16 GB de RAM
ollama pull qwen3.5:2b        # ~3 GB    · más rápido en portátiles sin GPU
ollama pull qwen3.5           # latest = 9b (~7 GB) · más calidad, más lento en CPU
ollama list                   # modelos descargados (nombre exacto para Ajustes)
ollama run qwen3.5:4b "hola"  # prueba rápida en la terminal

# ---- 3) Cualquier otro modelo gratuito del catálogo ----
# Catálogo completo: https://ollama.com/library
ollama pull llama3.2:3b       # Meta Llama 3.2 · ligero
ollama pull gemma3:4b         # Google Gemma 3 · ligero y multimodal
ollama pull mistral           # Mistral AI · 7B, muy popular
ollama pull deepseek-r1:7b    # DeepSeek R1 · razonamiento
ollama pull qwen2.5-coder:7b  # Qwen orientado a programación
"""))
    s.append(P("**Modelos Qwen recomendados según tu hardware** (tamaños de descarga orientativos):", "body2"))
    s.append(table(
        ["Modelo", "Tamaño", "Cuándo elegirlo"],
        [["`qwen3.5:0.8b`", "~1,2 GB", "Equipos muy modestos; tareas sencillas y respuestas muy rápidas."],
         ["`qwen3.5:2b`", "~2,7–3,1 GB", "Portátil sin GPU; buen equilibrio velocidad/calidad."],
         ["`qwen3.5:4b`", "~3,3–4,0 GB", "**Recomendado sin GPU** con 8–16 GB de RAM (el que mejor "
          "funciona en un equipo como el de esta guía)."],
         ["`qwen3.5` (`:latest`)", "~6,6–7,6 GB (9b)", "GPU de 8 GB+ o CPU con 16 GB de RAM; más calidad, "
          "pero nota más lenta en CPU."],
         ["`qwen3.5:27b` y superiores", "≥ 17 GB", "Solo con GPU dedicada de gran memoria o servidor."]],
        [43 * mm, 31 * mm, 100 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(callout(
        "Ajustes exactos para Ollama en la app",
        "Proveedor: **Ollama (local)** · Base URL: `http://localhost:11434` (la app llama a "
        "`/api/chat`; no añadas `/v1`) · Modelo: el nombre exacto que muestra `ollama list` "
        "(p. ej. `qwen3.5:4b`; `qwen3.5` a secas equivale a `qwen3.5:latest`). Pulsa **🔌 Probar "
        "conexión**: si todo va bien verás «Conexión OK». La primera prueba puede tardar 20–40 s "
        "porque Ollama carga el modelo en memoria (más aún sin GPU); las siguientes son rápidas y el "
        "modelo permanece cargado 30 minutos. Si al ejecutar `ollama serve` aparece «address already "
        "in use», el servicio ya está en marcha (no hace falta arrancar otro). Si falta el modelo, la "
        "app te dice el comando `ollama pull …` que debes ejecutar.", "tip"))
    s.append(callout(
        "¿GPU o CPU? ¿Y los modelos «:cloud»?",
        "Ollama funciona sin GPU, pero la velocidad depende de la memoria disponible: un modelo "
        "debe caber en la RAM/VRAM. Sin GPU, empieza por modelos de 3–4B (qwen3.5:4b, llama3.2:3b, "
        "gemma3:4b); los de 7B o más funcionan en CPU pero tardan bastante más por respuesta. "
        "Todos los modelos locales del catálogo son **gratis e ilimitados**. Los modelos con "
        "etiqueta `:cloud` (p. ej. `deepseek-v4.1-flash:cloud`) no se descargan: se ejecutan en los "
        "servidores de Ollama y requieren iniciar sesión con `ollama signin` (cuenta gratuita con "
        "límites de uso). La app también los detecta y los marca con ☁.", "info"))

    s.append(H2("4.3 Usar tu suscripción: Claude, Codex y Gemini por CLI"))
    s.append(P(
        "Si ya pagas una suscripción de Claude, ChatGPT (Codex) o Gemini, puedes usarla desde la "
        "plataforma **sin API key ni coste por token**. La app ejecuta el CLI que tengas instalado y "
        "con la sesión iniciada, le pasa el prompt por la entrada estándar y lee la respuesta. El "
        "comando es editable, por si tu versión usa otros parámetros, y **🔌 Probar conexión** lo "
        "valida.", "body"))
    s.append(figure("18-settings-cli.png",
                    "Ajustes con el proveedor «Claude · suscripción (CLI)» seleccionado: campo "
                    "«Comando del CLI», modelo opcional y la ayuda con los tokens {prompt} y {model}.",
                    164, 100))
    s.append(H3("Instalar e iniciar sesión en cada CLI"))
    s.append(table(
        ["CLI", "Instalar / iniciar sesión", "Comando en Ajustes"],
        [["**Claude**", "Instala Claude Code y ejecuta `claude` una vez para iniciar sesión con tu "
          "cuenta (suscripción). Comprueba con `claude -p \"hola\"`.",
          "`claude -p --output-format text`"],
         ["**Codex (ChatGPT)**", "Instala el CLI de Codex y ejecuta `codex login` (cuenta de "
          "ChatGPT). Comprueba con `codex exec \"hola\"`.",
          "`codex exec`"],
         ["**Gemini**", "Instala el CLI de Gemini y ejecuta `gemini` una vez para iniciar sesión "
          "con tu cuenta de Google. Comprueba con `gemini -p \"hola\"`.",
          "`gemini -p {prompt}`"]],
        [26 * mm, 92 * mm, 56 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.extend(bullets([
        "**Token `{prompt}`:** si el comando lo incluye, el prompt se pasa como argumento ahí; si no, "
        "se envía por la entrada estándar (stdin).",
        "**Token `{model}`:** se sustituye por el modelo que escribas en «Modelo (opcional)»; si lo "
        "dejas vacío, se usa el modelo por defecto del CLI (y el parámetro `--model` se omite).",
        "El backend debe ejecutarse con **tu mismo usuario** para reutilizar la sesión del CLI "
        "(`~/.claude`, `~/.codex`, `~/.gemini`).",
    ]))
    s.append(callout(
        "Ejemplos con modelo",
        "Claude: `claude -p --output-format text --model {model}` · Gemini: `gemini -m {model} -p "
        "{prompt}`. Si un CLI no está instalado, **🔌 Probar conexión** te avisa de que falta el "
        "ejecutable y de que inicies sesión.", "tip"))

    s.append(H2("4.4 Reglas del programa por plataforma"))
    s.append(P(
        "Muchas plataformas exigen **requisitos de participación**: registrarte con un alias de email "
        "concreto, enviar un **User-Agent** determinado o incluir una **cabecera HTTP** con tu "
        "usuario. En esta tarjeta los defines una vez por plataforma y, cuando un proyecto use esa "
        "plataforma, **la IA los aplica automáticamente** en todos los planes, comandos y guías.", "body"))
    s.append(figure("19-settings-rules.png",
                    "Tarjeta «Reglas del programa por plataforma» en Ajustes, con la plantilla de "
                    "Secur0: alias de email, User-Agent y cabecera obligatorios.", 164, 100))
    s.append(table(
        ["Campo", "Para qué sirve", "Ejemplo (Secur0)"],
        [["Usuario / handle", "Tu nombre de usuario en la plataforma. Sustituye a `[username]`.",
          "`d1ngirhack`"],
         ["Email / alias", "Patrón para registrar cuentas de prueba (cambia `[alias]` por uno propio "
          "en cada cuenta).", "`[alias]@imnotahacker.com`"],
         ["User-Agent", "Cabecera User-Agent obligatoria en cada petición.",
          "`Secur0-[username]-[user-agent]`"],
         ["Cabeceras HTTP", "Una por línea (`Nombre: valor`); se añaden a todas las peticiones.",
          "`X-Secur0-Username: [username]`"],
         ["Otras reglas", "Texto libre con más normas (horarios, límites, prohibiciones).",
          "«no automatizar escaneos agresivos»"]],
        [34 * mm, 84 * mm, 56 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(callout(
        "Cómo lo usa la IA",
        "El token `[username]` se sustituye por tu apodo. La app añade el User-Agent y las cabeceras a "
        "todas las peticiones de las herramientas que ejecuta y, si le falta algún dato, no envía nada: te "
        "lo pide en la ventana **Te toca a ti**. En las guías te indica cómo ponerlas en Burp "
        "(Proxy → Match and Replace). Así tus pruebas cumplen las normas del programa y cuentan. "
        "Recuerda pulsar **💾 Guardar ajustes**.", "tip"))

    s.append(H2("4.5 Ejecución de herramientas (modo híbrido)"))
    s.extend(bullets([
        "**Ejecutar automáticamente las herramientas instaladas:** cuando la herramienta existe en "
        "el sistema (Kali o `~/.local/bin`) y la app puede hacer cumplir los límites del programa, se "
        "ejecuta sola; si no, te lo pide en la ventana **Te toca a ti** con el comando exacto.",
        "**Timeout por comando (segundos):** límite de tiempo para cada herramienta (300 por defecto). "
        "Al agotarse, el paso queda como **parcial** y conserva lo encontrado. Auméntalo si nuclei o ffuf "
        "se quedan a medias, sobre todo con un límite de peticiones bajo.",
        "**Tu apodo / handle (para el PDF):** aparece en la portada y en la cabecera del reporte "
        "(p. ej. `d1ngirhack`). Si lo dejas vacío se usa «BugBounty AI».",
        "**Herramientas detectadas:** la tabla inferior muestra el estado de las herramientas de "
        "reconocimiento. En esta instalación aparecen 22/22 instaladas.",
    ]))
    s.append(H2("4.6 Instalar herramientas en Kali sin sudo"))
    s.append(P(
        "Si ejecutas en Kali Linux y alguna herramienta aparece como no instalada, colócala en "
        "`~/.local/bin` (ya está en el PATH de la app) o instálala con `go install` / `pipx`. "
        "Las plantillas de Nuclei se guardan en `~/.local/nuclei-templates` y las listas de "
        "Seclists en `~/.local/share/seclists/`. Tras instalar, recarga la página de Ajustes.", "body"))
    s.append(H2("4.7 Privacidad: cifrar ajustes, evidencias y sesiones (opcional)"))
    s.append(P(
        "Por defecto, los ajustes (incluidas las claves de API), las evidencias, las sesiones/cookies y "
        "las contraseñas de cuentas de prueba se guardan sin cifrar en `backend/data/app.db` y en sus "
        "copias `app.db.copia-*`. Si quieres protegerlos, la app puede cifrarlos con una clave **Fernet** "
        "guardada en un archivo aparte. La variable de entorno `BUGBOUNTY_KEY_FILE` indica dónde está ese "
        "archivo. Se cifran todos los ajustes (claves de API, servidores MCP y webhook), las contraseñas "
        "de las cuentas de prueba, la bitácora de evidencias (`finding_evidence` y `findings.evidence`), "
        "las sesiones A/B (`project_sessions`) y las cookies del navegador (`browser_cookies`). Al "
        "arrancar con la clave, la app cifra también lo que tenías guardado sin cifrar, en `app.db` y en "
        "sus copias, y reescribe esos archivos para que no queden restos legibles.", "body"))
    s.extend(bullets([
        "**Crea la clave una sola vez** y guárdala **fuera** del repositorio y de la carpeta de datos, "
        "con permisos solo para tu usuario. Si la pones dentro, o la pueden leer otros, la app la rechaza.",
        "**Define la variable cada vez que arranques la app.** Lo nuevo se cifra al guardarlo y lo "
        "antiguo, al arrancar.",
        "**Si aparece «Ajustes bloqueados»**, la app no encuentra la clave original o sus permisos no son "
        "seguros. No borra ni sobrescribe nada: restaura el archivo de clave y reinicia la app.",
    ]))
    s.append(Spacer(1, 2 * mm))
    s.append(code(
        'export BUGBOUNTY_KEY_FILE="$HOME/.config/bugbounty-ai/settings.fernet"\n'
        "backend/.venv/bin/python - <<'PY'\n"
        "import os\n"
        "from pathlib import Path\n"
        "from cryptography.fernet import Fernet\n"
        'path = Path(os.environ["BUGBOUNTY_KEY_FILE"])\n'
        "path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)\n"
        "with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), \"wb\") as f:\n"
        "    f.write(Fernet.generate_key())\n"
        "PY"))
    s.append(callout(
        "Qué no cubre el cifrado",
        "Los correos y nombres de las cuentas, las hipótesis, los proyectos y el resto de la base de datos "
        "no se cifran. Tampoco las **copias que saques tú** fuera de la carpeta de datos, ni los bloques "
        "antiguos que el disco pueda conservar: si te preocupa, cambia las claves y contraseñas. Sin la "
        "clave original no se pueden recuperar los datos cifrados: guarda una copia protegida. Un programa "
        "que pueda leer a la vez la base de datos y la clave también puede descifrarlos.", "warn"))
    s.append(H2("4.8 Sandbox de ejecución (Docker o bubblewrap)"))
    s.append(P(
        "En **Ajustes → 🧱 Sandbox de ejecución** puedes activar el aislamiento de las herramientas. "
        "El selector **Modo de sandbox** admite `auto` (prefiere Docker y, si no está, usa bubblewrap), "
        "`docker` (obligatorio) o `bwrap` (obligatorio). La tarjeta muestra si Docker y el demonio "
        "funcionan, si existe la imagen `bugbounty-ai-tools` y si `bwrap` está instalado.", "body"))
    s.extend(bullets([
        "**Modo Docker:** cada herramienta, `curl` y los comandos de solo lectura del verificador se "
        "ejecutan en un contenedor efímero sin privilegios (`--cap-drop ALL`, "
        "`--security-opt no-new-privileges`), raíz de solo lectura, límites de CPU/memoria/PIDs y solo "
        "la carpeta de trabajo de la tarea montada en `/work`. El contenedor se borra al terminar.",
        "**Construir la imagen:** pulsa **🐳 Construir imagen de herramientas** (`POST /api/sandbox/build`), "
        "o ejecuta `docker build -t bugbounty-ai-tools backend/sandbox`. Incluye herramientas de "
        "reconocimiento, plantillas de Nuclei y Seclists.",
        "**Modo bubblewrap:** usa `bwrap` con raíz de solo lectura y solo la carpeta de trabajo escribible.",
        "**Si la sandbox está activada y no hay ninguna disponible**, la app no ejecuta nada: el paso "
        "queda en manual o inconcluso con el motivo. Nunca se ejecuta sin aislar. También puedes activarla "
        "con `BUGBOUNTY_SANDBOX=1`.",
    ]))
    s.append(H2("4.9 MCP de Burp Suite y servidores MCP (opcional)"))
    s.append(P(
        "BugBounty AI puede hablar con un servidor **MCP de Burp Suite** para leer si está disponible y "
        "traer el historial de peticiones de Burp. Es opcional: sin él, la app funciona igual.", "body"))
    s.extend(bullets([
        "**Instalar la extensión:** en Burp Suite ve a **Extensions > BApp Store**, busca "
        "**MCP Server** (PortSwigger) e instálala.",
        "**Activar el servidor MCP:** abre la pestaña/panel **MCP** de Burp, actívala y copia la URL/puerto "
        "que muestra (por ejemplo `http://127.0.0.1:1337` o el puerto que indique la extensión).",
        "**Conectar la app:** si la URL/puerto no es `http://127.0.0.1:1337`, arranca el backend con "
        "`BUGBOUNTY_BURP_MCP_URL=http://127.0.0.1:<puerto>` delante de `uvicorn`.",
        "**Comprobar:** `GET /api/burp-mcp/status` devuelve `{\"available\": true, \"url\": \"...\"}`; "
        "`POST /api/burp-mcp/history` intenta traer el historial de Burp.",
    ]))
    s.append(code(
        "BUGBOUNTY_BURP_MCP_URL=http://127.0.0.1:9876 \\\n"
        "  uvicorn app.main:app --host 127.0.0.1 --port 8000\n"
        "curl http://127.0.0.1:8000/api/burp-mcp/status"))
    s.append(callout(
        "Si no tienes Burp MCP",
        "No pasa nada: `/api/burp-mcp/status` devolverá `{\"available\": false}` y el resto de la app "
        "(guías, verificador, payloads, reportes) funciona igual.", "tip"))
    s.append(P(
        "En **Ajustes → 🧩 Servidores MCP** también puedes añadir cualquier servidor MCP genérico "
        "(HTTP/SSE, JSON-RPC) con nombre, URL, token y cabeceras extra (`Clave: valor` por línea). Desde "
        "la misma tarjeta puedes editarlo, borrarlo y pulsar **🔌 Probar herramientas** para listar las "
        "herramientas que expone. Los tokens y cabeceras no se muestran en la interfaz. En **Ajustes → "
        "🔔 Notificaciones por webhook** guardas la URL del webhook y envías una notificación de prueba.",
        "body"))
    s.append(PageBreak())
    return s


def sec_5() -> list:
    s = list(H1("5. Crear un proyecto"))
    s.append(P(
        "Un proyecto equivale a un programa autorizado. En la pantalla **Proyectos**, pulsa "
        "**＋ Nuevo proyecto** (arriba a la derecha) y rellena el formulario.", "lead"))
    s.append(figure("05-new-project-modal.png",
                    "Formulario «Nuevo proyecto de bug bounty» con un ejemplo real: The Hackers Labs, "
                    "plataforma «otro» (Secur0), idioma del reporte «Español» y la URL del programa.", 150, 92))
    s.append(table(
        ["Campo", "Qué poner", "Ejemplo"],
        [["Nombre del programa *", "Nombre claro e identificable (obligatorio).", "The Hackers Labs — VDP (Secur0)"],
         ["Plataforma", "Lista desplegable: hackerone, bugcrowd, intigriti, yeswehack, synack u **otro**.",
          "otro"],
         ["Idioma del reporte PDF", "Inglés (recomendado para triage internacional) o español si el "
          "programa lo acepta.", "Español (Secur0 / The Hackers Labs)"],
         ["URL del programa", "Enlace exacto a la página del programa en la plataforma.", "URL de Secur0"],
         ["Descripción / notas", "Resumen del programa, si paga o no, NDA, foco, plazos.", "VDP sin recompensa…"]],
        [34 * mm, 82 * mm, 58 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(P(
        "Al pulsar **Crear proyecto →**, la app te lleva directamente a la pestaña **🎯 Scope** del "
        "nuevo proyecto. El siguiente paso, y el más importante, es definir el alcance.", "body"))
    s.append(callout(
        "Idioma del reporte",
        "Genera el reporte final en **inglés** salvo que el programa acepte explícitamente español. "
        "The Hackers Labs / Secur0 admite español, por eso el proyecto de ejemplo está configurado "
        "en español.", "info"))
    s.append(callout(
        "Carpeta de trabajo en disco (automática)",
        "Al crear el proyecto, la app genera junto a ella la carpeta "
        "`Proyectos/<nombre del proyecto>/` con dos subcarpetas: **`evidencias/`** (donde se copian "
        "las capturas que subes a los hallazgos) y **`reportes/`** (donde se copia cada PDF que "
        "generas). La carpeta raíz del proyecto te sirve para clonar o descargar lo que necesites y "
        "tener todo ordenado por programa. Los proyectos creados antes de esta función reciben su "
        "carpeta al arrancar el backend.", "tip"))
    s.append(PageBreak())
    return s


def sec_6() -> list:
    s = list(H1("6. Definir el scope y las reglas"))
    s.append(P(
        "La pestaña **🎯 Scope** es el corazón de la seguridad de la plataforma. Aquí pegas lo que "
        "el programa autoriza y lo que excluye. El motor de scope usará estos datos para permitir o "
        "bloquear cada comando y objetivo.", "lead"))
    s.append(figure("15-scope-import.png",
                    "Pestaña Scope tras importar el texto del programa: aparece un aviso con el resultado "
                    "de la extracción heurística y el activo in-scope ya clasificado como «Otro activo».", 164, 100))

    s.append(H2("6.1 Importar el scope desde texto"))
    s.extend(bullets([
        "Copia el bloque de scope **tal cual** lo muestra la plataforma (incluye cabeceras como "
        "`In scope:` / `Out of scope:` y las exclusiones).",
        "Pégalo en el cuadro **📥 Importar scope desde texto del programa** y pulsa "
        "**🧠 Extraer scope del texto**. También puedes usar **📎 Cargar archivo** con un `.txt`, "
        "el CSV de scope de HackerOne o el JSON de scope de Burp.",
        "El CSV de HackerOne usa `eligible_for_submission` para decidir qué entra y qué queda "
        "excluido; el JSON de Burp interpreta `target.scope.include/exclude` y las regex habituales "
        "de host. Estos dos formatos no necesitan IA y conservan las instrucciones de cada activo.",
        "Con IA configurada, el modelo separa activos y extrae reglas; sin IA se usa un extractor "
        "heurístico con expresiones regulares que reconoce dominios, wildcards, URLs, IPs, rangos "
        "CIDR y repositorios.",
        "El resultado se añade al formulario **sin guardar**. Revisa siempre antes de pulsar "
        "**💾 Guardar scope y reglas**.",
        "Si un activo ya existe, no se duplica. Los repositorios (`github.com/org/repo`, "
        "`gitlab.com/...`, Bitbucket, Codeberg) se clasifican como **Otro activo**.",
        "Debajo del importador aparece la tarjeta **⚙️ Configuración que debes revisar**: lista los "
        "requisitos de participación detectados en el texto (email/alias de registro, User-Agent, "
        "cabeceras HTTP obligatorias, rate limit y cuentas de prueba) y los compara con tu apodo, el "
        "correo de pruebas, las reglas de la plataforma y el límite del proyecto. Cada fila indica si "
        "está **✓ Configurado**, **Falta configurar**, **⚠️ Revisar** o es una **ℹ️ Nota**. En "
        "HackerOne entiende `<username>@wearehackerone.com` y la instrucción de añadir `(h1)` al "
        "User-Agent existente, guardada como `[user-agent] (h1)`.",
        "El botón **💾 Aplicar configuración detectada** guarda el email, el User-Agent y las cabeceras "
        "en las reglas de la plataforma del proyecto y ajusta el rate limit si el programa lo pide; el "
        "apodo y el correo de las cuentas de prueba se terminan de configurar en **Ajustes**. Si el "
        "texto menciona otra plataforma, la tarjeta te avisa para que lo revises.",
    ]))
    s.append(figure("02-scope-top.png",
                    "Parte superior de la pestaña Scope: aviso del motor de scope, importador de texto y "
                    "lista In scope con el repositorio de The Hackers Labs clasificado como «Otro activo».", 164, 100))

    s.append(H2("6.2 Revisar In scope y Out of scope"))
    s.append(P(
        "Cada activo tiene un **tipo** (Dominio, Wildcard, URL, IP, Rango CIDR u Otro activo), un "
        "**valor** y una **nota** opcional. Puedes añadir, editar o eliminar activos con los botones "
        "de cada fila. En **🚫 Out of scope** añade las exclusiones: aunque un wildcard incluya un "
        "subdominio, si aparece excluido se bloqueará.", "body"))
    s.append(figure("03-scope-rules.png",
                    "Parte inferior de Scope: lista Out of scope, reglas del programa, idioma del reporte, "
                    "URL del programa y probador de scope.", 164, 100))

    s.append(H2("6.3 Reglas del programa"))
    s.extend(bullets([
        "Pega en **📜 Reglas del programa** las prohibiciones, tipos de vulnerabilidad excluidos, "
        "requisitos de participación y plazos. Se incluyen en el proyecto y el PDF las resume en el "
        "anexo de alcance.",
        "En **Máximo de peticiones por segundo** pon el límite que indique el programa (10 si no dice "
        "nada). Es una media: algunas herramientas concentran sus peticiones en picos breves.",
        "Elige el **Idioma del reporte PDF** (inglés o español) y revisa la **URL del programa**.",
        "Pulsa **💾 Guardar scope y reglas** al terminar. Sin guardar, los cambios no se aplican.",
    ]))

    s.append(callout(
        "Cómo se interpreta cada entrada",
        "`*.example.com` cubre el dominio y sus subdominios. `https://api.example.com/v1` autoriza "
        "**solo** esa ruta, con ese protocolo y puerto; sin ruta, todo ese sitio. Un rango excluido "
        "dentro de otro autorizado se respeta. Si una entrada no se puede aplicar, verás un aviso "
        "arriba en esta pestaña.", "info"))
    s.append(H2("6.4 Probar el scope antes de trabajar"))
    s.append(P(
        "En **🧪 Probar el scope**, escribe una URL o host y pulsa **Comprobar**. La app responde "
        "**PERMITIDO** (azul/verde) o **BLOQUEADO** (rojo) con el motivo. En el ejemplo, "
        "`https://github.com/CuriosidadesDeHackers/TheHackersLabs-Academy` se bloquea como host "
        "porque el repositorio es un activo de tipo «Otro activo» y no autoriza escaneo de red.", "body"))
    s.append(figure("04-scope-test-blocked.png",
                    "Probador de scope: el host github.com queda bloqueado porque el repositorio no es un "
                    "activo de red. Así se evita escanear infraestructura de terceros por error.", 164, 100))
    s.append(callout(
        "Antes de lanzar cualquier escaneo",
        "Comprueba que el objetivo que vas a probar aparece como PERMITIDO. Si dudas, añade la "
        "exclusión correspondiente o consulta la política del programa. El bloqueo del motor de "
        "scope es una red de seguridad, no un sustituto de leer las reglas.", "warn"))
    s.append(PageBreak())
    return s


def sec_7() -> list:
    s = list(H1("7. Caso práctico real: The Hackers Labs (Secur0)"))
    s.append(P(
        "Esta sección usa un programa real y público de la plataforma Secur0 para mostrar cómo "
        "trasladar su información a la aplicación y cómo trabajar dentro de sus límites. La página "
        "del programa es:", "lead"))
    s.append(P("**https://app.secur0.com/programs/vdp/The%20Hackers%20Labs#details**", "body"))

    s.append(H2("7.1 Ficha del programa"))
    s.append(table(
        ["Aspecto", "Información real del programa"],
        [["Plataforma", "Secur0 (HACK 4 BOUNTY, S.L.) — VDP (Vulnerability Disclosure Program)."],
         ["Modalidad", "Divulgación de vulnerabilidades **sin compensación económica**."],
         ["Safe Harbor", "Sí: protege las investigaciones de buena fe realizadas conforme a la política."],
         ["Confidencialidad", "**NDA** con Secur0. La divulgación pública requiere autorización previa por escrito."],
         ["Divulgación coordinada", "Remediación ideal en un máximo de **90 días**. Si el fallo afecta a "
          "terceros, notificar a **INCIBE** (`incidencias@incibe-cert.es`)."],
         ["Alcance (pestaña Scopes)", "**WITHIN SCOPE:** `github.com/CuriosidadesDeHackers/TheHackersLabs-Academy` "
          "(repositorio público de GitHub → revisión de código). **OUT OF SCOPE:** vacío."],
         ["Requisitos de participación", "Email: `[alias]@imnotahacker.com` · User-Agent: "
          "`Secur0-[username]-[user-agent]` · Cabecera HTTP: `X-Secur0-Username: [username]`."],
         ["Estadísticas (20/12/2026)", "106 reportes totales · 10 en los últimos 90 días · 7 aceptados · "
          "0 aceptados en 90 días · triage medio 323.2 h · resolución media 16.1 h."],
         ["Envío de reportes", "Botón **Start report** en la página del programa en Secur0."],
         ["Repositorio", "`https://github.com/CuriosidadesDeHackers/TheHackersLabs-Academy`"]],
        [38 * mm, 136 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(callout(
        "Lo más importante de este programa",
        "El alcance es **solo el repositorio de código**. No autoriza escanear `github.com` ni "
        "ningún servicio de terceros. En la app se registra como activo **Otro activo**; las "
        "pruebas se hacen clonando el repositorio y revisando el código y los laboratorios en local. "
        "Cualquier hallazgo debe afectar a la academia o a sus usuarios reales, no ser un ejemplo "
        "teórico o una vulnerabilidad educativa intrascendente.", "warn"))

    s.append(H2("7.2 Qué mirar en la página de Secur0"))
    s.extend(bullets([
        "**Details / descripción:** modalidad del programa (VDP sin pago), Safe Harbor, NDA y "
        "plazos. Confirma que entiendes las condiciones antes de investigar.",
        "**Scopes:** la lista WITHIN SCOPE y OUT OF SCOPE. En este programa solo hay un repositorio "
        "GitHub y ninguna exclusión listada.",
        "**Participation requirements:** los requisitos de identificación (alias de email, "
        "User-Agent y cabecera `X-Secur0-Username`) que debes usar en tus interacciones.",
        "**Reglas y acciones no permitidas:** lo que no puedes hacer (ver 7.3) y los tipos de "
        "vulnerabilidad que quedan fuera de alcance.",
        "**Stats:** número de reportes, aceptados y tiempos de triage. Te ayudan a calibrar "
        "expectativas: el triage puede tardar semanas.",
        "**Start report:** el botón desde el que se envía el informe cuando tengas uno listo.",
    ]))
    s.append(callout(
        "Cómo usar esta app con The Hackers Labs",
        "El proyecto **The Hackers Labs — VDP (Secur0)** ya viene preconfigurado con estos datos "
        "(nombre, URL, plataforma «otro», idioma español, scope «Otro activo», reglas y requisitos). "
        "Puedes abrirlo en Proyectos y empezar directamente en la sección 7.5.", "tip"))

    s.append(H2("7.3 Reglas, acciones prohibidas y tipos excluidos"))
    s.append(P("**Acciones no permitidas por el programa (no hacer nunca):**", "body2"))
    s.extend(bullets([
        "Copiar, alterar o eliminar datos del sistema; modificar parámetros del sistema.",
        "Instalar malware (virus, gusanos, troyanos…).",
        "Ataques DDoS, ingeniería social o phishing; spam.",
        "Robo de contraseñas o ataques de fuerza bruta.",
        "Interceptar, almacenar o recibir comunicaciones no accesibles al público.",
        "Usar, mantener, comunicar o distribuir información no pública obtenida ilegalmente.",
        "Extorsión.",
    ], mark="✗"))
    s.append(Spacer(1, 1.5 * mm))
    s.append(P("**Tipos de vulnerabilidad fuera de alcance (no reportar):**", "body2"))
    s.append(table(
        ["Categoría", "Ejemplos que el programa no acepta como hallazgo"],
        [["Teóricas o con interacción improbable", "Navegadores o sistemas operativos obsoletos sin soporte, "
          "broken link hijacking, tabnabbing, content spoofing / inyección de texto, acceso físico, "
          "self-XSS, self-DoS."],
         ["Teóricas sin impacto real", "Clickjacking en páginas sin acciones sensibles; CSRF en formularios "
          "sin acciones sensibles (p. ej. logout); CORS permisivo sin impacto demostrado; divulgación de "
          "versión del software, mensajes de error o cabeceras descriptivas (stack traces, errores); CSV "
          "injection; open redirect sin impacto adicional demostrado."],
         ["Buenas prácticas / hardening", "Configuraciones SSL/TLS, falta de SSL pinning, gestión de cookies "
          "(flags HttpOnly/Secure), CSP, SPF/DKIM/DMARC y la mayoría de problemas de rate limiting."]],
        [42 * mm, 132 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(P("**Principios de conducta:**", "body2"))
    s.extend(bullets([
        "**Proporcionalidad:** accede solo al mínimo necesario para demostrar el fallo; no interrumpas "
        "la disponibilidad ni excedas lo necesario.",
        "Interactúa solo con cuentas de prueba propias o con permiso explícito.",
        "Si encuentras datos sensibles (PII, PHI, tarjetas…), **detente y envía el informe de inmediato**.",
        "Prohibido probar activos fuera del alcance.",
    ], mark="✓"))

    s.append(H2("7.4 Cómo rellenar el proyecto en la app"))
    s.append(P(
        "Si prefieres crear el proyecto a mano, usa exactamente estos valores en el formulario de "
        "**Nuevo proyecto** (Figura 4) y en la pestaña **Scope**:", "body"))
    s.append(table(
        ["Campo de la app", "Valor recomendado para The Hackers Labs"],
        [["Nombre", "`The Hackers Labs — VDP (Secur0)`"],
         ["Plataforma", "`otro`"],
         ["Idioma del reporte PDF", "`Español`"],
         ["URL del programa", "`https://app.secur0.com/programs/vdp/The%20Hackers%20Labs#details`"],
         ["In scope", "Tipo **Otro activo** · valor `github.com/CuriosidadesDeHackers/TheHackersLabs-Academy` "
          "· nota «Repositorio de código: no autoriza escaneo de red»"],
         ["Out of scope", "Vacío (el programa no lista exclusiones)."],
         ["Reglas del programa", "Pega el bloque de texto de abajo."]],
        [38 * mm, 136 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(P("Bloque de reglas y requisitos listo para copiar en **📜 Reglas del programa**:", "body2"))
    rules = """PARTICIPACIÓN (requisitos de la plataforma Secur0)
- Email: usar alias [alias]@imnotahacker.com
- User-Agent: Secur0-[username]-[user-agent]
- Cabecera HTTP: X-Secur0-Username: [username]

MODALIDAD
- VDP de The Hackers Labs en Secur0: sin compensación económica.
- Safe Harbor para investigaciones de buena fe conforme a la política.
- NDA con Secur0 (HACK 4 BOUNTY, S.L.) y divulgación coordinada: remediación
  ideal en máximo 90 días; la divulgación pública requiere autorización previa
  por escrito; si afecta a terceros, notificar a INCIBE
  (incidencias@incibe-cert.es).
- Alcance real: solo el repositorio de GitHub TheHackersLabs-Academy
  (revisión de código fuente). No atacar github.com ni servicios de terceros.
- Envío del informe: botón "Start report" en la página del programa en Secur0.

ACCIONES NO PERMITIDAS
- Copiar, alterar o eliminar datos del sistema; modificar parámetros.
- Instalar malware (virus, gusanos, troyanos...).
- Ataques DDoS, ingeniería social o phishing; spam.
- Robo de contraseñas o ataques de fuerza bruta.
- Interceptar, almacenar o recibir comunicaciones no accesibles al público.
- Usar, mantener, comunicar o distribuir información no pública obtenida
  ilegalmente. Extorsión.

VULNERABILIDADES FUERA DE ALCANCE (no reportar)
- Teóricas o con interacción improblable (sic): navegadores/SO obsoletos sin
  soporte, broken link hijacking, tabnabbing, content spoofing/inyección de
  texto, acceso físico, self-XSS / self-DoS.
- Clickjacking en páginas sin acciones sensibles; CSRF en formularios sin
  acciones sensibles (p. ej. logout); CORS permisivo sin impacto demostrado;
  divulgación de versión, mensajes de error o cabeceras descriptivas (stack
  traces); CSV injection; open redirect sin impacto adicional demostrado.
- Hardening / buenas prácticas: SSL/TLS, SSL pinning, flags de cookies
  (HttpOnly/Secure), CSP, SPF/DKIM/DMARC, rate limiting.

PRINCIPIOS
- Proporcionalidad: mínimo acceso necesario; no interrumpir la disponibilidad.
- Interactuar solo con cuentas de prueba propias o con permiso explícito.
- Si encuentras datos sensibles (PII, PHI, tarjetas...), detente y envía el
  informe de inmediato.
- Prohibido testear activos fuera del alcance."""
    rules = rules.replace("improbable (sic)", "improbable")
    s.append(code(rules))

    s.append(H2("7.5 Flujo recomendado para revisar el repositorio"))
    s.append(P(
        "Al ser un activo de código, no se lanza un escaneo de red. El trabajo es una **revisión de "
        "código y de los laboratorios** documentada paso a paso en la app:", "body"))
    s.append(table(
        ["#", "Acción", "Cómo / dónde"],
        [["1", "Leer README, estructura y licencia", "Abre el repositorio en el navegador o clónalo."],
         ["2", "Clonar el repositorio", "`git clone https://github.com/CuriosidadesDeHackers/TheHackersLabs-Academy.git`"],
         ["3", "Buscar secretos y credenciales", "`grep -RInE` sobre tokens, claves, contraseñas, `.env`, "
          "configuraciones; revisa también el historial con `git log -S`."],
         ["4", "Revisar dependencias y CI", "`package.json`, `requirements.txt`, `Dockerfile` y workflows de "
          "GitHub Actions (permisos, `pull_request_target`, secretos expuestos)."],
         ["5", "Revisar laboratorios y ejemplos", "XSS, SQLi, command injection, IDOR/BOLA, SSRF, path "
          "traversal, deserialización, bypass de autenticación y lógica. Distingue ejemplos didácticos "
          "intencionados de fallos reales con impacto."],
         ["6", "Reproducir en local", "Usa cuentas y datos de prueba; no uses infraestructura de terceros ni "
          "datos reales. Guarda evidencia y capturas."],
         ["7", "Registrar el hallazgo", "🐞 Vulnerabilidades → ＋ Añadir manual; rellena campos, guía con "
          "capturas y CVSS (secciones 10 a 12)."],
         ["8", "Generar el PDF y enviar", "📄 Reportes PDF → Generar PDF; adjúntalo en Secur0 con "
          "**Start report** (sección 14)."]],
        [7 * mm, 47 * mm, 120 * mm], align_center=(0,)))
    s.append(Spacer(1, 2 * mm))
    s.append(P("Comandos útiles de revisión local (ejecutar dentro del repositorio clonado):", "body2"))
    s.append(code("""
git clone https://github.com/CuriosidadesDeHackers/TheHackersLabs-Academy.git
cd TheHackersLabs-Academy

# Estructura y archivos sensibles
find . -maxdepth 3 -type f | sort | head -80
find . -iname ".env*" -o -iname "*secret*" -o -iname "*config*"

# Búsqueda de credenciales y patrones peligrosos
grep -RInE "api[_-]?key|secret|passwd|password|token|BEGIN .*PRIVATE KEY" .
grep -RInE "eval\\(|exec\\(|innerHTML|dangerouslySetInnerHTML|pickle\\.loads|subprocess" .
git log --oneline --all -n 30

# Historial de una cadena concreta (sustituye PATRON)
git log -S "PATRON" --oneline --all
"""))
    s.append(callout(
        "No confundas un laboratorio con un bug",
        "Muchos repositorios educativos incluyen vulnerabilidades a propósito para enseñar. Un "
        "ejemplo didáctico dentro de un directorio de laboratorio no es automáticamente un hallazgo "
        "válido. Antes de reportar, pregúntate: ¿afecta a usuarios o sistemas reales de la academia? "
        "¿Tiene impacto demostrable? ¿Encaja en los tipos aceptados por el programa?", "warn"))

    s.append(H2("7.6 Dónde pulsar para «buscar vulnerabilidades» según el activo"))
    s.append(table(
        ["Tipo de activo", "Dónde pulsar en la app", "Qué hacer después"],
        [["Red / web (dominio, wildcard, URL, IP, CIDR)",
          "Proyecto → **🤖 Escaneos IA** → escribe objetivo e instrucciones → elige fases → "
          "**🤖 Lanzar escaneo**. Después entra en **🧭 Metodología → 🧭 Generar / actualizar triaje** "
          "y abre el checklist OWASP del tipo de activo.",
          "Revisa pasos ejecutados y manuales, pega salidas, pulsa **🧠 Analizar con IA** y luego "
          "**🐞 Ver vulnerabilidades**."],
         ["Repositorio de código («Otro activo», como The Hackers Labs)",
          "No uses Escaneos IA. Ve a **🧭 Metodología** para los checklists y trabaja con la revisión "
          "manual de 7.5. Para documentar: **🐞 Vulnerabilidades → ＋ Añadir manual**.",
          "Crea el hallazgo, genera la guía, sube capturas, aplica CVSS y genera el PDF."]],
        [43 * mm, 71 * mm, 60 * mm]))
    s.append(PageBreak())
    return s


def sec_8() -> list:
    s = list(H1("8. Metodología y triaje manual"))
    s.append(P(
        "La pestaña **🧭 Metodología** es el puente entre el reconocimiento y el trabajo manual. "
        "Convierte lo observado en hipótesis comprobables y te da listas de pruebas con comandos "
        "para no dejar huecos.", "lead"))
    s.append(figure("11-methodology.png",
                    "Pestaña Metodología: hipótesis de ataque (triaje de superficie) y checklists OWASP "
                    "WSTG por tipo de activo. El progreso se guarda por proyecto.", 164, 100))
    s.append(H2("8.1 Hipótesis de ataque"))
    s.extend(bullets([
        "Se generan automáticamente al analizar un escaneo o manualmente con **🧭 Generar / actualizar "
        "triaje**. Con IA se redactan y priorizan; sin IA se usa un generador heurístico.",
        "Cada hipótesis muestra su activo, prioridad (alta, media, baja), categoría, estado y una barra "
        "de progreso con el checklist de comprobaciones.",
        "Marca las comprobaciones hechas, cambia el estado (nueva, en revisión, confirmada, descartada) "
        "y convierte una hipótesis confirmada en hallazgo con el botón correspondiente.",
        "Un hallazgo **descartado no se borra**: queda como documentación de lo probado.",
    ]))
    s.append(H2("8.2 Checklists OWASP WSTG"))
    s.append(table(
        ["Checklist", "Qué cubre", "Pruebas"],
        [["🔐 Login, registro y sesiones", "Autenticación, reset de contraseña, 2FA, JWT y gestión de "
          "sesión (WSTG-ATHN / WSTG-SESS).", "10"],
         ["🔌 API REST / GraphQL", "IDOR/BOLA, mass assignment, autorización por función y GraphQL "
          "(WSTG-ATHZ / WSTG-APIT).", "9"],
         ["📁 Subida de archivos", "Bypass de extensiones, XSS almacenado vía SVG, traversal y exposición "
          "de archivos (WSTG-BUSL).", "7"],
         ["💳 Pagos, carritos y cupones", "Manipulación de precios, cantidades negativas, race conditions "
          "y webhooks.", "8"],
         ["🔗 WebSockets", "CSWSH, autenticación del handshake e inyección/IDOR en mensajes "
          "(WSTG-CLNT-10).", "5"],
         ["🧠 Lógica de negocio e infraestructura", "Bypass de workflows, escalada y configuraciones "
          "frágiles (CORS, cabeceras, SSRF…).", "—"]],
        [52 * mm, 106 * mm, 16 * mm], align_center=(2,)))
    s.append(Spacer(1, 2 * mm))
    s.append(P(
        "Elige el tipo de activo, pulsa para crear el checklist y copia los comandos con el botón "
        "**Copiar**. Para The Hackers Labs, usa las listas como inspiración para tu revisión de "
        "código (por ejemplo, autorización/IDOR y lógica de negocio) además de las búsquedas de 7.5.", "body"))
    s.append(PageBreak())
    return s


def sec_9() -> list:
    s = list(H1("9. Escaneos con IA y modo híbrido"))
    s.append(P(
        "La pestaña **🤖 Escaneos IA** orquesta el reconocimiento y el escaneo sobre activos de red "
        "incluidos en el scope. **Solo tiene sentido si tu scope contiene dominios, wildcards, URLs, "
        "IPs o rangos CIDR.** Para un repositorio de código (The Hackers Labs) no debes lanzar "
        "escaneos.", "lead"))
    s.append(figure("12-scans.png",
                    "Pestaña Escaneos IA: objetivo opcional para la IA, selección de fases y botón "
                    "«Lanzar escaneo». Debajo aparecerá la lista de escaneos con sus pasos.", 164, 100))
    s.append(H2("9.1 Lanzar un escaneo paso a paso"))
    s.append(table(
        ["Paso", "Qué hacer"],
        [["1. Objetivo / instrucciones", "Opcional. Escribe el foco en lenguaje natural: «Céntrate en el "
          "panel de administración y en posibles IDOR en la API. Evita escaneos ruidosos». La IA lo usa "
          "para planificar; sin IA se ignoran las instrucciones libres."],
         ["2. Elegir fases", "Marca una o varias: Reconocimiento pasivo, Superficie web, JS & secretos, "
          "Escaneo y Verificación dirigida."],
         ["3. Pulsar 🤖 Lanzar escaneo", "La app planifica los pasos y, justo antes de cada uno, comprueba objetivo y "
          "opciones y añade cabeceras y límites. Solo puede haber un escaneo en marcha por proyecto."],
         ["4. Seguir el progreso", "Cada paso muestra su estado y el motivo. **Bloqueado**: fuera del scope, no se "
          "ejecuta y no tienes que hacer nada. **Parcial**: se agotó el tiempo. **Interrumpido**: la app se "
          "cerró. Con **⏹ Parar escaneo** se cierran la herramienta y sus procesos."],
         ["5. Te toca a ti", "Si la app necesita algo, se abre una ventana (sección 9.2). El escaneo sigue "
          "mientras tanto con lo que puede."],
         ["6. Analizar con IA", "La app analiza las salidas al terminar. Si después envías resultados a mano, "
          "pulsa **🧠 Analizar con IA**: añade lo nuevo sin duplicar ni tocar lo que hayas editado. Después pulsa **🐞 Ver vulnerabilidades**."],
         ["7. 🔎 Analizar JS", "Descarga el bundle JS in-scope y extrae endpoints `/api/...`, source maps "
          "(`.js.map`) expuestos, configs accesibles y secretos; crea hipótesis en Metodología."]],
        [42 * mm, 132 * mm]))
    s.append(H2("9.2 La ventana «Te toca a ti»"))
    s.append(figure("20-te-toca-a-ti.png",
                    "Ventana «Te toca a ti»: motivo, pasos, comando para copiar y cuadro para enviar "
                    "el resultado.", 164, 100))
    s.extend(bullets([
        "**Falta un dato** (por ejemplo, tu usuario en la plataforma): escríbelo y pulsa **Guardar y "
        "continuar**. Se guarda en Ajustes y la app sigue sola.",
        "**Tienes que ejecutar algo:** comprueba que el programa lo permite, copia el comando, ejecútalo en "
        "tu terminal y pega la salida o sube un `.txt`. También puedes pulsar **No encontré nada** u "
        "**Omitir**. La app no controla lo que ejecutas tú: respeta el scope y el límite de velocidad.",
        "**Si la cierras,** queda el aviso «Tienes N tareas pendientes» en el escaneo y en la lista de "
        "proyectos. Con **Avisarme si estoy en otra pestaña** recibes una notificación del navegador.",
    ]))
    s.append(H2("9.3 Fases disponibles"))
    s.append(table(
        ["Fase", "Descripción", "Herramientas típicas"],
        [["Reconocimiento pasivo", "Subdominios, fingerprinting, WAF.",
          "subfinder, assetfinder, gau, waybackurls"],
         ["Superficie web", "HTTP probing, crawling y URLs históricas.", "httpx, katana, gau"],
         ["JS & secretos", "Endpoints ocultos y claves en JavaScript.", "katana + jsluice, nuclei"],
         ["Escaneo", "nmap, nuclei, nikto y fuzzing de rutas.", "nmap, nuclei, nikto, ffuf"],
         ["Verificación dirigida", "XSS, SQLi y parámetros (más ruidoso).", "dalfox, sqlmap, arjun"],
         ["Navegador autónomo", "La IA navega la web y prueba accesos entre cuentas (opcional).",
          "navegador propio (Chromium + proxy)"]],
        [38 * mm, 58 * mm, 78 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(P(
        "Los pasos automáticos se ejecutan con las herramientas detectadas en tu sistema. Si la app "
        "se ejecuta en Windows sin WSL/Kali, la mayoría de herramientas no estarán disponibles y los "
        "pasos se convertirán en guías manuales para que los ejecutes en tu entorno de pruebas.", "body"))
    s.append(callout(
        "Pivoting automatizado acotado",
        "Tras analizar un escaneo, la app puede encadenar un pivoting automático de como máximo "
        "**2 rondas de 8 pasos** con los objetivos descubiertos que sigan dentro del scope. Cada "
        "comando vuelve a pasar por los mismos controles antes de ejecutarse.", "info"))
    s.append(callout(
        "Para The Hackers Labs",
        "No lances escaneos: el único activo es un repositorio de código. Si lo intentas, el motor de "
        "scope bloqueará cualquier comando contra `github.com`. Trabaja con la revisión manual de la "
        "sección 7.5 y la pestaña Metodología.", "warn"))
    s.append(callout(
        "Ayuda integrada: paneles «¿Qué hago aquí?»",
        "Tanto en **Escaneos** como en **Metodología** hay paneles desplegables de ayuda que "
        "explican el flujo paso a paso (pon el scope y deja que la IA haga el resto). Si no sabes por "
        "dónde empezar, ábrelos.", "tip"))
    s.append(callout(
        "Programas que NO permiten escaneo automático",
        "Muchos programas prohíben escáneres ruidosos o fuzzing agresivo. **Antes de lanzar**, lee "
        "las reglas. Si prohíben automatización: usa solo **Reconocimiento pasivo** (consultas a "
        "fuentes públicas y unas pocas peticiones normales a la web) y haz el resto a mano desde la pestaña **Metodología** (hipótesis y checklists "
        "WSTG) con tu navegador y Burp. Respeta siempre los rate limits.", "warn"))

    s.append(H2("9.4 Navegador autónomo (opcional)"))
    s.append(P(
        "En la fase **Navegador**, la IA abre un navegador real y recorre la web del programa para "
        "encontrar fallos de lógica y de control de acceso (IDOR/BOLA) que las herramientas no ven: "
        "inicia sesión con tus **cuentas de prueba** y compara qué ve cada una. Es opcional y se "
        "instala aparte desde **Ajustes**; el resto de la app funciona sin él.", "body"))
    s.append(figure("21-navegador-ajustes.png",
                    "Ajustes → Navegador autónomo: instalación, correo para las cuentas de prueba y "
                    "límites de la sesión.", 150, 104))
    s.extend(bullets([
        "**Control de scope en cada petición:** todo su tráfico pasa por un proxy propio que valida el "
        "scope también en HTTPS, inyecta las cabeceras del programa y limita la velocidad. Lo que se "
        "sale (incluidas redirecciones y WebSockets) se bloquea.",
        "**Cuentas de prueba:** se definen en el proyecto (pestaña Escaneos). La IA **nunca ve las "
        "contraseñas**; escribe `{{cuenta.A.contraseña}}` y la app pone el valor. No uses contraseñas "
        "personales.",
        "**Nunca** paga ni borra. Los CAPTCHA y la verificación por SMS te los pasa a ti.",
    ]))
    s.append(figure("22-navegador-permiso.png",
                    "Antes de registrarse, enviar un formulario o modificar datos, la IA te pide "
                    "permiso mostrando exactamente qué va a enviar y a dónde.", 150, 92))
    s.append(P(
        "Puedes **Permitir una vez**, permitir ese tipo de petición durante la sesión, o decir **No**. "
        "En la ventana visible ves lo que hace y puedes pulsar **⏹ Parar** o **Tomar el control** en "
        "cualquier momento.", "body"))
    s.append(figure("23-navegador-panel.png",
                    "Panel del navegador durante el escaneo: acciones, página actual y recursos de "
                    "otros dominios bloqueados (que puedes permitir uno a uno).", 150, 78))
    s.append(H2("9.5 Grabador de tráfico y sesiones A/B"))
    s.append(P(
        "Cada intercambio **in-scope** que hace el navegador queda guardado en la pestaña **🌐 Tráfico** "
        "con sus cabeceras, cuerpos (hasta 20 KB), tiempo, tamaño, estado y cuenta. Puedes filtrar por "
        "host, método, cuenta, estado o texto; abrir una petición para ver su detalle; copiarla como "
        "**cURL**; exportar todo en **HAR 1.2 / JSON**; vaciar el tráfico capturado; o **adjuntar una "
        "petición como evidencia** de un hallazgo. Las contraseñas, cookies y tokens se enmascaran antes "
        "de guardar.", "body"))
    s.extend(bullets([
        "**Sesiones A/B automáticas:** con las cuentas de prueba creadas (botón **🤖 Auto-crear A y B** "
        "en la pestaña Escaneos), el navegador las registra o inicia sesión y el proxy guarda las cookies "
        "de cada cuenta. Al terminar la fase se exportan solas a las sesiones A (atacante) y B (víctima) "
        "del proyecto, que el auto-probe usa para confirmar IDOR/BOLA cruzando accesos.",
        "**Importar del navegador:** en **🔐 Configurar sesión** puedes volver a copiar las cookies "
        "capturadas cuando quieras con el botón **🍪 Importar del navegador**.",
    ]))
    s.append(callout(
        "Con una IA en la nube, el contenido de las páginas sale de tu equipo",
        "El navegador envía a tu proveedor de IA el texto de las páginas que recorre. Si no debe salir "
        "de tu máquina, usa un modelo local con Ollama. Un modelo pequeño (p. ej. 4B) puede ser lento "
        "y quedarse corto en webs complejas.", "warn"))

    s.append(PageBreak())
    return s


def sec_10() -> list:
    s = list(H1("10. Hallazgos: registrar y documentar"))
    s.append(P(
        "La pestaña **🐞 Vulnerabilidades** guarda todo lo encontrado. Los hallazgos pueden crearse "
        "automáticamente al analizar un escaneo o a mano con **＋ Añadir manual**.", "lead"))
    s.append(figure("06-findings-list.png",
                    "Lista de Vulnerabilidades: severidad, título, activo, CVSS, número de capturas, riesgo "
                    "de duplicado, estado editable y origen (IA o manual).", 164, 100))
    s.append(H2("10.1 Campos de un hallazgo"))
    s.append(table(
        ["Campo", "Qué escribir"],
        [["Título", "Conciso y específico: tipo de fallo + activo o función afectada."],
         ["Severidad", "critical, high, medium, low o info. Si aplicas un vector CVSS válido, la "
          "puntuación y la severidad se sincronizan con el cálculo."],
         ["CVSS / Vector CVSS", "Puntuación 0.0–10.0 y vector `CVSS:3.1/AV:.../...` (sección 12)."],
         ["CWE", "Debilidad asociada (p. ej. CWE-79 XSS, CWE-89 SQLi, CWE-639 IDOR, CWE-798 credenciales)."],
         ["Activo", "URL, host, endpoint o repositorio exacto donde se manifiesta."],
         ["Tipo de vulnerabilidad", "XSS, SQLi, IDOR, SSRF, hardcoded credentials, business logic…"],
         ["Descripción", "Qué es, dónde está y por qué ocurre, con el detalle técnico justo."],
         ["Impacto", "Consecuencia real para el programa o sus usuarios (confidencialidad, integridad, "
          "disponibilidad, negocio)."],
         ["Remediación", "Cómo corregirlo: medidas concretas y verificables."],
         ["Pasos de reproducción", "Lista ordenada de pasos: título, detalle, comando exacto y captura "
          "que debe tomarse (sección 11)."],
         ["Evidencia", "Salida de terminal, respuesta HTTP literal, fragmento de código, cabeceras… "
          "Texto plano; las imágenes van en la galería."],
         ["Estado", "draft, verified, reported, accepted, rejected, duplicate o informative."]],
        [38 * mm, 136 * mm]))

    s.append(H2("10.2 Generar la guía de reproducción"))
    s.append(P(
        "Abre un hallazgo haciendo clic en su fila. En la parte superior del detalle verás la "
        "severidad, el CVSS, el vector, el CWE, el activo, el origen y el **riesgo de duplicado**. "
        "El botón **🧠 Generar guía paso a paso** produce o actualiza la guía en español:", "body"))
    s.extend(bullets([
        "Con IA: redacta explicación, pasos, verificación, consejos de triage y una lista de capturas "
        "imprescindibles. Si la IA falla, usa el fallback.",
        "Sin IA: crea una guía determinista a partir de la evidencia guardada, con **📸 Captura que "
        "debes hacer** en cada paso y una checklist de capturas. Si no había captura indicada, añade "
        "una por defecto según el activo y el comando.",
        "**🧪 Evaluar duplicado** (con IA) o la heurística local estima si el hallazgo se parece a un "
        "known-issue del programa y muestra un riesgo de duplicado con puntuación.",
        "**✏️ Editar** permite modificar cualquier campo, incluidos los pasos y sus indicaciones de "
        "captura, y la calculadora CVSS (Figura 15).",
    ]))
    s.append(figure("07-finding-detail-top.png",
                    "Detalle de un hallazgo: badges de severidad, CVSS, vector, CWE y activo; tarjeta "
                    "«¿Merece la pena enviarlo?» con la prioridad y el pago orientativo; y botones para "
                    "generar la guía o editar.", 164, 100))
    s.append(H2("10.3 ¿Merece la pena enviarlo? Prioridad P1–P5 y pago orientativo"))
    s.append(P(
        "Antes de invertir tiempo en redactar y enviar un reporte, abre el hallazgo: la tarjeta "
        "**💰 ¿Merece la pena enviarlo?** aparece encima del riesgo de duplicado y responde a dos "
        "preguntas: si conviene enviarlo y cuánto podrían pagar aproximadamente.", "body"))
    s.extend(bullets([
        "**Recomendación:** `✅ Sí, envíalo`, `🤔 Revísalo antes` o `🚫 No lo envíes`, con una "
        "explicación en español de por qué y qué mejorar antes de enviarlo.",
        "**Prioridad P1–P5:** se deriva del CVSS v3.1 (o de la severidad si no hay vector): P1 es "
        "crítico (9.0–10.0), P2 alto (7.0–8.9), P3 medio (4.0–6.9), P4 bajo (0.1–3.9) y P5 "
        "informativo. Es la nomenclatura habitual de las plataformas de bug bounty.",
        "**Pago orientativo:** rango aproximado en USD o EUR para ese P1–P5 según la plataforma del "
        "proyecto (HackerOne, Bugcrowd, Intigriti, YesWeHack, Synack o genérico). La tabla "
        "**Pago orientativo por prioridad** muestra los cinco niveles y resalta el del hallazgo.",
        "**Modalidad del programa:** si las reglas o la descripción indican **VDP / sin compensación "
        "económica** (como The Hackers Labs en Secur0), la tarjeta lo marca como `VDP · sin "
        "recompensa económica`, muestra 0 y explica que se envía por reputación, ranking y Safe "
        "Harbor, no por dinero.",
        "**Alcance:** si el activo del hallazgo no está en el scope declarado (o coincide con una "
        "exclusión), aparece `⚠️ Fuera de scope` y la recomendación pasa a «No lo envíes». Si está "
        "dentro, verás `Dentro del scope`.",
        "**Duplicados y ruido:** un riesgo de duplicado alto, los hallazgos informativos o los "
        "típicos de escáner/mejoras de configuración bajan la recomendación; si las reglas del "
        "programa tienen una lista de «fuera de alcance / no reportar», se avisa cuando el tipo de "
        "fallo coincide.",
        "**🧠 Reevaluar con IA:** botón opcional que pide a la IA una segunda opinión y afina la "
        "recomendación y las cifras dentro de la tabla orientativa (nunca promete pagos ni cambia "
        "un hallazgo fuera de scope a «sí»).",
    ]))
    s.append(table(
        ["Prioridad", "Qué suele ser", "HackerOne (USD, orientativo)", "VDP (Secur0)"],
        [["P1", "Crítico: RCE, toma de control, fuga masiva", "2.000 – 10.000", "0 (sin recompensa)"],
         ["P2", "Alto: acceso no autorizado relevante", "1.000 – 5.000", "0 (sin recompensa)"],
         ["P3", "Medio: impacto limitado demostrable", "500 – 2.000", "0 (sin recompensa)"],
         ["P4", "Bajo: fuga o cambio menor", "100 – 1.000", "0 (sin recompensa)"],
         ["P5", "Informativo: sin impacto de seguridad", "0 – 250", "0 (sin recompensa)"]],
        [18 * mm, 63 * mm, 48 * mm, 45 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(callout(
        "Las cifras son solo orientativas",
        "Los rangos son estimaciones basadas en pagos públicos habituales para que priorices tu "
        "trabajo; no son una promesa ni una oferta. El pago real depende del programa, de su "
        "política de recompensas, del impacto demostrado y de la decisión del triage; en programas "
        "privados o críticos puede ser muy superior. Un duplicado o un informativo no se suelen "
        "pagar. Además, los datos de pago y duplicado son internos: no se incluyen en el PDF que "
        "envías al programa.", "info"))
    s.append(PageBreak())
    return s


def sec_11() -> list:
    s = list(H1("11. Pasos de reproducción y capturas de pantalla"))
    s.append(P(
        "Un buen reporte se demuestra solo si el triage puede repetirlo y verlo con sus propios ojos. "
        "Por eso cada paso de reproducción incluye una instrucción explícita de **qué captura de "
        "pantalla tomar**, y cada captura se sube al hallazgo para incrustarse en el PDF.", "lead"))
    s.append(H2("11.1 La instrucción de captura en cada paso"))
    s.append(P(
        "En el detalle del hallazgo, cada paso muestra debajo del comando un recuadro verde con "
        "**📸 Captura que debes hacer**. Si el campo estaba vacío, la app genera una indicación por "
        "defecto a partir del activo y del comando.", "body"))
    s.append(figure("08-finding-steps-captures.png",
                    "Pasos de reproducción: título, detalle, comando exacto con botón Copiar e indicación "
                    "de la captura que debe tomarse en cada paso.", 164, 100))
    s.append(P("Al editar los pasos (o al generar la guía con IA) rellena el campo **📷 Captura que hay que tomar en este paso**. Una buena instrucción incluye:", "body"))
    s.extend(checks([
        "**Qué pantalla o petición** debe verse (navegador, DevTools → Network/Response, terminal, editor).",
        "**La URL completa** y el **payload o entrada** usada, para que sea reproducible.",
        "**La respuesta o resultado** que confirma el fallo (dato devuelto, diálogo, cabecera, código de estado).",
        "**Una referencia de cuenta, identificador o marca de tiempo** que demuestre que es tu prueba.",
        "**Antes y después** cuando el impacto sea un cambio de estado (por ejemplo, acceso a un recurso ajeno).",
        "Al menos una captura inicial (recurso accesible y en scope) y una final (impacto real demostrado).",
    ]))
    s.append(callout(
        "Privacidad y seguridad de las capturas",
        "No incluyas datos personales de terceros, contraseñas, tokens completos ni secretos reales. "
        "Tapa o difumina parcialmente los valores sensibles y usa cuentas de prueba propias. Si "
        "encuentras datos sensibles reales, detente y reporta de inmediato.", "warn"))

    s.append(H2("11.2 Subir capturas al hallazgo (Evidencia visual)"))
    s.append(P(
        "En la parte inferior del detalle del hallazgo está la sección **📸 Evidencia visual — capturas "
        "de pantalla**. Pulsa **＋ Subir capturas** y selecciona una o varias imágenes.", "body"))
    s.append(figure("09-finding-gallery.png",
                    "Galería de evidencia visual: miniaturas, tamaño, pie de foto editable, selector de paso "
                    "asociado, botón «Guardar pie» y eliminar. Las capturas se incrustan en el PDF con su "
                    "pie de figura.", 164, 100))
    s.append(table(
        ["Acción", "Detalle"],
        [["Formatos admitidos", "PNG, JPG/JPEG o WEBP. Se valida que el archivo sea una imagen real con "
          "Pillow (no basta con cambiar la extensión)."],
         ["Tamaño y cantidad", "Máximo **10 MB** por archivo y **12 capturas** por hallazgo."],
         ["Pie de foto", "Escribe un texto claro y pulsa **💾 Guardar pie**. Ejemplo: «Línea 5 de "
          "config_ejemplo.py con la credencial; URL del repositorio visible»."],
         ["Paso asociado", "Selecciona el paso de reproducción al que corresponde. En el PDF aparece como "
          "«Figura N - Paso X - pie de foto»."],
         ["Eliminar", "Botón ✕ de la tarjeta. Borra también el archivo del servidor."],
         ["Dónde se guardan", "`backend/data/screenshots/` con el formato `{id_hallazgo}-{uuid}.png|jpg|webp`. "
          "Al borrar el hallazgo o el proyecto se limpian sus archivos."]],
        [38 * mm, 136 * mm]))
    s.append(P(
        "Puedes hacer clic en una miniatura para abrirla a tamaño completo y comprobar que el texto es "
        "legible. En el PDF se escalan a un máximo de 165 mm de ancho por 105 mm de alto, por lo que "
        "conviene que la captura tenga la zona importante nítida y sin recortes.", "body"))

    s.append(H2("11.3 Guía «masticada»: Burp Suite y dos cuentas paso a paso"))
    s.append(P(
        "Al pulsar **🧠 Generar guía paso a paso**, la IA recibe el hallazgo y las reglas del "
        "proyecto, y redacta una guía pensada para que no tengas que improvisar nada. En un "
        "hallazgo web, la guía y los pasos incluyen:", "body"))
    s.extend(checks([
        "**Preparación de Burp Suite como primer paso:** abrir Burp, confirmar el listener en "
        "`127.0.0.1:8080` (Proxy > Proxy settings), configurar el proxy del navegador (FoxyProxy o "
        "similar), instalar el certificado CA desde `http://burp`, dejar Proxy > Intercept en "
        "«Intercept is off» y comprobar que las peticiones aparecen en **Proxy > HTTP history**.",
        "**Ruta de clics exacta en cada acción:** seleccionar la petición en HTTP history, clic "
        "derecho > **Send to Repeater** (`Ctrl+R`), cambiar un solo parámetro en la pestaña "
        "Repeater, pulsar **Send** (`Ctrl+Enter`) y comparar código de estado, longitud y cuerpo "
        "de la respuesta.",
        "**Fuzzing y codificación:** `Ctrl+I` / clic derecho > **Send to Intruder** para probar "
        "varios valores (Sniper/Battering ram, payloads, Start attack, ordenar por Status/Length), "
        "**Decoder** para codificar/decodificar y **Collaborator** (o un listener propio) para "
        "SSRF o fallos ciegos.",
        "**Dos cuentas de prueba cuando el fallo lo exige (IDOR/BOLA, BFLA, CSRF, lógica, "
        "roles…):** dos perfiles de navegador independientes, proxy configurado en ambos, dos "
        "alias de correo, registro y verificación en cada perfil, inicio de sesión, y qué hace la "
        "**Cuenta A (atacante)** frente a la **Cuenta B (víctima)**, con sus IDs/cookies anotados.",
        "**Hallazgos de código (repositorios):** la guía se adapta y no inventa Burp; indica "
        "`git clone`, abrir el archivo y la línea exacta, `grep -n`, `git log -S`, `git blame` o "
        "herramientas de secretos, con capturas del editor/terminal.",
        "**Contexto del programa:** se tienen en cuenta las reglas y requisitos de participación "
        "(por ejemplo, en Secur0: alias `[alias]@imnotahacker.com`, User-Agent "
        "`Secur0-[username]-[user-agent]` y cabecera `X-Secur0-Username`).",
    ]))
    s.append(P(
        "Los pasos de preparación (Burp, creación de las dos cuentas) se guardan como **primeros "
        "pasos de reproducción**, de modo que el reporte PDF explica el entorno completo antes de "
        "la explotación. Cada paso mantiene su recuadro verde **📸 Captura que debes hacer** con la "
        "ventana, URL, petición y respuesta exactas que deben verse. Sin IA configurada, la guía "
        "determinista añade también los pasos genéricos de Burp Suite y de creación de cuentas "
        "cuando el tipo de hallazgo lo requiere.", "body"))
    s.append(callout(
        "Paciencia con la IA local",
        "Con Ollama en CPU un modelo de 4B puede tardar varios minutos en escribir una guía tan "
        "detallada; verás el aviso «La IA está redactando una guía muy detallada…» y el botón con "
        "el indicador de carga. No cierres la ventana: la petición admite hasta 10 minutos. Las "
        "siguientes llamadas son más rápidas si el modelo sigue cargado en memoria.", "tip"))
    s.append(callout(
        "Burp Suite desde cero (dentro de cada guía)",
        "Si no dominas Burp, en cada guía de reproducción hay un desplegable **«🧰 Burp Suite desde "
        "cero»** que explica, con clics exactos, cómo instalarlo y abrirlo, poner el proxy, instalar "
        "el certificado para ver HTTPS, encontrar tu petición en **Proxy → HTTP history**, mandarla a "
        "**Repeater** (Ctrl+R) y a **Intruder** (Ctrl+I), inyectar el User-Agent y las cabeceras "
        "obligatorias con **Match and Replace**, y preparar **dos cuentas** para IDOR. Resuelve el "
        "«no sé cómo llegar».", "tip"))
    s.append(H2("11.4 Cuándo activar el proxy de Burp"))
    s.append(P(
        "El proxy del navegador (127.0.0.1:8080, activado con FoxyProxy o en la configuración de red) "
        "debe estar **activo siempre que quieras que Burp vea tus peticiones**. Actívalo en estos casos:", "body"))
    s.extend(bullets([
        "**Antes de navegar por la web del objetivo** para capturar la petición en Proxy > HTTP history.",
        "**Antes de iniciar sesión con la Cuenta A o B** si vas a copiar el token/cookie de sesión.",
        "**Antes de subir un fichero, enviar un formulario o editar tu perfil** para interceptar esa petición.",
        "**En cualquier paso de la guía que muestre el aviso «🌐 PROXY DE BURP: activa el proxy…»** — "
        "las guías y los playbooks marcan con el campo `proxy: true` los pasos que lo necesitan y la "
        "interfaz muestra la etiqueta «🌐 Activa el proxy de Burp».",
        "**No hace falta** el proxy activo para lanzar `curl` en terminal ni para Repeater una vez "
        "copiada la petición. Si no ves tráfico en HTTP history, revisa que el proxy esté en ON.",
    ]))
    s.append(H2("11.5 Verificar automáticamente y sesión del proyecto"))
    s.append(P(
        "Junto a cada paso de reproducción está el botón **⚡ Verificar automáticamente**: ejecuta el "
        "comando `curl` del paso (de forma segura, solo si está dentro del scope) y analiza si la "
        "salida confirma o descarta el fallo. También puedes pegar una salida con **Analizar salida**.", "body"))
    s.extend(bullets([
        "**Sesión del proyecto:** en la página del proyecto pulsa **🔐 Configurar sesión del proyecto** "
        "y añade tus cookies y headers (por ejemplo `session` de tu cuenta de prueba). Se inyectan "
        "automáticamente como cabeceras `-H` en los comandos `curl` del verificador.",
        "**Placeholder `<COOKIES>`:** si en un paso escribes `-H 'Cookie: <COOKIES>'`, se sustituye por "
        "todas las cookies configuradas.",
        "**Comprobación de seguridad:** solo se ejecutan comandos `curl` simples (sin pipes, redirecciones "
        "ni shell) y solo contra objetivos in-scope.",
    ]))
    s.append(H2("11.6 Galería de payloads"))
    s.append(P(
        "En cada proyecto hay una pestaña **🧪 Payloads** con payloads de bug bounty por tipo de "
        "vulnerabilidad (XSS, SQLi, SSRF, LFI, SSTI, XXE, RCE, open redirect, CORS, CSRF, JWT, subida, "
        "reset, lógica de negocio, deserialización, IDOR/BOLA, BFLA, takeover y race condition). Cada "
        "tarjeta muestra dónde se prueba, qué esperar y tiene botón de copiar. En el detalle de cada "
        "hallazgo aparecen **payloads sugeridos** según su tipo. También por API: "
        "`GET /api/payloads`, `GET /api/payloads/{categoria}` y `GET /api/payloads/suggest?text=...`.", "body"))
    s.append(H2("11.7 Analizar JS: endpoints ocultos, source maps y configs"))
    s.append(P(
        "En la pestaña de escaneos, el botón **🔎 Analizar JS** lanza `POST /api/scans/{id}/parse-js`: "
        "descarga el bundle JavaScript del objetivo in-scope, extrae endpoints `/api/...` que el crawl "
        "no encontró, detecta source maps (`.js.map`) expuestos, ficheros de configuración accesibles "
        "(firebase-applet-config.json, robots.txt, swagger.json…) y posibles secretos. Crea hipótesis "
        "en Metodología (deduplicadas) y marca los source maps expuestos como prioridad alta.", "body"))
    s.append(callout(
        "Payloads solo como PoC",
        "Son pruebas mínimas e inocuas (alert, id, sleep…). Úsalos únicamente en programas autorizados y "
        "dentro del scope; nunca con payloads destructivos ni exfiltración de datos de terceros.", "warn"))
    s.append(H2("11.8 Revisión de código OWASP Top 10 y verificación con comandos Linux"))
    s.append(P(
        "Para scopes que son un **repositorio de código** (Otro activo), la pestaña **🧑‍💻 Código** "
        "permite lanzar `POST /api/projects/{id}/code-review`: clona el repo in-scope en local (solo "
        "lectura) y aplica reglas OWASP Top 10 2021 (A01 control de acceso, A02 criptografía, A03 "
        "inyección, A04 diseño inseguro, A05 misconfiguración, A06 componentes antiguos, A07 auth/JWT, "
        "A08 deserialización, A09 logging, A10 SSRF) más secretos, creando hallazgos borrador con "
        "evidencia y pasos `grep`.", "body"))
    s.append(P(
        "El botón **⚡ Verificar automáticamente** ejecuta pasos de código con comandos Linux seguros de "
        "solo lectura: `grep`, `git` (log/show/blame/grep/diff/clone del repo in-scope), `sed`, `cat`, "
        "`head`, `tail`, `find`, `ls`, `pwd`, `wc`, `sort`, `uniq`, `cut`, `tr`, `diff` y `cd` dentro "
        "del espacio de trabajo. Rechaza pipes, redirecciones, `$()`, `rm` y opciones peligrosas; solo "
        "clona repositorios declarados como Otro activo in-scope.", "body"))
    s.append(PageBreak())
    return s


def sec_12() -> list:
    s = list(H1("12. Cálculo de vulnerabilidades con CVSS v3.1"))
    s.append(P(
        "BugBounty AI incluye una calculadora CVSS v3.1 en el formulario de edición y creación de "
        "hallazgos, y el backend valida y recalcula la puntuación cuando se guarda un vector. El PDF "
        "muestra el desglose completo para que el triage pueda verificarlo.", "lead"))
    s.append(figure("10-finding-edit-cvss.png",
                    "Calculadora CVSS v3.1 en el formulario de edición: métricas desplegables, vector "
                    "editable, subíndices en vivo y botón «Aplicar puntuación y severidad».", 164, 100))
    s.append(H2("12.1 Cómo usar la calculadora"))
    s.extend(bullets([
        "En el detalle del hallazgo pulsa **✏️ Editar** (o crea uno nuevo con **＋ Añadir manual**).",
        "Ajusta cada métrica en los desplegables o pega directamente un vector en el campo **Vector "
        "CVSS** (por ejemplo, el que sugiere el programa o tu propio análisis).",
        "La calculadora muestra en vivo la puntuación, la severidad, el subíndice de impacto (ISS), el "
        "impacto, la explotabilidad y la fórmula aplicada.",
        "Pulsa **Aplicar puntuación y severidad**: se rellenan la puntuación CVSS, la severidad y el "
        "vector canónico. Después pulsa **💾 Guardar**.",
        "Si el vector no es válido (falta una métrica o un valor no existe), la app lo indica y el "
        "backend rechaza el guardado con un error 400.",
        "Si guardas un vector válido, `cvss` se sincroniza siempre con el valor calculado; el vector "
        "se normaliza al orden estándar `CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...`.",
    ]))

    s.append(H2("12.2 Métricas y valores"))
    s.append(table(
        ["Métrica", "Opciones (código — significado)"],
        [["AV — Vector de ataque", "N — Red · A — Red adyacente · L — Local · P — Físico"],
         ["AC — Complejidad del ataque", "L — Baja · H — Alta"],
         ["PR — Privilegios requeridos", "N — Ninguno · L — Bajo · H — Alto (los pesos cambian si S=C)"],
         ["UI — Interacción de usuario", "N — Ninguna · R — Requerida"],
         ["S — Alcance", "U — Sin cambios · C — Cambiado"],
         ["C — Confidencialidad", "H — Alto · L — Bajo · N — Ninguno"],
         ["I — Integridad", "H — Alto · L — Bajo · N — Ninguno"],
         ["A — Disponibilidad", "H — Alto · L — Bajo · N — Ninguno"]],
        [48 * mm, 126 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(P(
        "**Fórmula (CVSS v3.1 Base Score):** ISS = 1 − (1−C)(1−I)(1−A). Si S=U, Impacto = 6.42 × ISS; "
        "si S=C, Impacto = 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)^15. "
        "Explotabilidad = 8.22 × AV × AC × PR × UI. "
        "Base = 0 si Impacto = 0; si S=U, redondear_hacia_arriba(min(Impacto + Explotabilidad, 10)); "
        "si S=C, redondear_hacia_arriba(min(1.08 × (Impacto + Explotabilidad), 10)).", "body"))

    s.append(H2("12.3 Escala de severidad"))
    s.append(table(
        ["Puntuación CVSS", "Severidad en la app", "Color"],
        [["9.0 – 10.0", "critical (crítica)", "Morado"],
         ["7.0 – 8.9", "high (alta)", "Rojo"],
         ["4.0 – 6.9", "medium (media)", "Ámbar"],
         ["0.1 – 3.9", "low (baja)", "Azul"],
         ["0.0", "info (informativa)", "Gris"]],
        [45 * mm, 85 * mm, 44 * mm]))

    s.append(H2("12.4 Ejemplos prácticos"))
    s.append(table(
        ["Vector CVSS v3.1", "Puntuación", "Severidad", "Caso típico"],
        [["`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`", "7.5", "Alta",
          "Credencial hardcodeada con acceso de lectura a un servicio (ejemplo de la guía)."],
         ["`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`", "6.1", "Media",
          "XSS reflejado en un formulario (requiere interacción de la víctima)."],
         ["`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`", "9.8", "Crítica",
          "Ejecución remota de código o toma de control total sin autenticación."],
         ["`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N`", "3.1", "Baja",
          "Fuga limitada de información que requiere privilegios y alta complejidad."]],
        [62 * mm, 18 * mm, 20 * mm, 74 * mm], font="td_small", align_center=(1, 2)))
    s.append(Spacer(1, 2 * mm))
    s.append(callout(
        "Sé honesto con la puntuación",
        "El vector CVSS debe reflejar el impacto real demostrado, no el peor escenario imaginable. "
        "Los programas de VDP suelen rechazar reportes con severidad inflada o teóricos. Si dudas, "
        "explica en el impacto qué necesitaste para explotar el fallo y deja que el triage ajuste "
        "la severidad. La puntuación es solo base: no incluye métricas temporales ni ambientales.", "tip"))
    s.append(PageBreak())
    return s


def sec_13() -> list:
    s = list(H1("13. Generar el reporte PDF profesional"))
    s.append(P(
        "Cuando tengas los hallazgos documentados con sus capturas y CVSS, genera el informe desde la "
        "pestaña **📄 Reportes PDF**. El resultado es un PDF profesional, con portada, resumen "
        "ejecutivo, alcance, metodología, índice, detalle por hallazgo y anexos.", "lead"))
    s.append(figure("13-reports.png",
                    "Pestaña Reportes PDF: aviso de contenido, selector de idioma, lista de hallazgos con "
                    "CVSS y número de capturas, botón «Generar PDF» y lista de reportes generados con "
                    "descarga.", 164, 100))
    s.append(H2("13.1 Pasos para generar el PDF"))
    s.append(table(
        ["Paso", "Qué hacer"],
        [["1", "Entra en el proyecto → **📄 Reportes PDF**."],
         ["2", "Marca o desmarca los hallazgos que quieres incluir en la tabla (todos vienen marcados por "
          "defecto)."],
         ["3", "Elige el idioma del reporte (inglés o español). Para The Hackers Labs / Secur0, español."],
         ["4", "Pulsa **📄 Generar PDF (N)**. El PDF se abre en una pestaña nueva y aparece en la lista "
          "**📚 Reportes generados**."],
         ["5", "Descarga o adjunta el archivo con el botón **⬇ Descargar** o desde "
          "`http://localhost:8000/api/reports/<archivo>.pdf`."]],
        [11 * mm, 163 * mm], align_center=(0,)))
    s.append(Spacer(1, 2 * mm))
    s.append(P("**Qué incluye exactamente el PDF generado:**", "body2"))
    s.append(table(
        ["Sección del PDF", "Contenido"],
        [["Portada", "Título, programa, plataforma, fecha, referencia del archivo, URL del programa, "
          "investigador y clasificación de confidencialidad."],
         ["Resumen de riesgo (portada)", "Contadores por severidad, riesgo global, CVSS máximo y medio."],
         ["1. Resumen ejecutivo", "Narrativa con la distribución de severidades, KPIs (total, CVSS máximo, "
          "CVSS medio, riesgo global), tabla de distribución con barras e índice de hallazgos."],
         ["2. Alcance y metodología", "Metodología de pruebas, explicación del cálculo CVSS, nota de scope, "
          "activos in-scope y out-of-scope, reglas del programa y trazabilidad de escaneos y herramientas."],
         ["Detalle de cada hallazgo", "Cabecera con badge de severidad; metadatos (CVSS, vector, CWE, activo, "
          "tipo, estado, origen, duplicado, fechas); descripción e impacto."],
         ["Cálculo CVSS v3.1", "Tabla de métricas con valor y peso, subíndice ISS, impacto, explotabilidad, "
          "fórmula, puntuación base y calificación. Si no hay vector, se indica que la puntuación es manual."],
         ["Pasos para reproducir", "Pasos numerados con detalle (incluidos los de preparación de Burp "
          "Suite y creación de dos cuentas si aplican), comando en bloque de código y recuadro "
          "«CAPTURA REQUERIDA» con la instrucción de captura del paso."],
         ["Evidencia de soporte", "Bloque de texto con la salida, respuesta HTTP o fragmento de código."],
         ["Evidencia visual (capturas)", "Cada captura incrustada y escalada, con pie de figura «Figura N - "
          "Paso X - pie de foto»."],
         ["Remediación y referencias", "Medidas correctivas y enlaces a CWE, especificación CVSS v3.1, OWASP "
          "Cheat Sheet Series y política del programa."],
         ["Anexo A", "Referencia de la escala CVSS v3.1 y su correspondencia con la severidad."],
         ["Anexo B", "Copia del alcance (in/out) y reglas del programa."],
         ["Anexo C", "Checklist de evidencias por hallazgo: capturas pendientes y capturas adjuntas."]],
        [43 * mm, 131 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(figure_row(
        [("pdf-ejemplo-portada.png", "Portada del reporte de ejemplo"),
         ("pdf-ejemplo-resumen.png", "Resumen ejecutivo con distribución"),
         ("pdf-ejemplo-pasos.png", "Pasos con captura requerida")],
        "Vistas previas del PDF de ejemplo generado con dos hallazgos demostrativos de Example Corp, un programa ficticio "
        "(disponible en docs/Ejemplo-Reporte-Example-Corp.pdf). El CVSS se desglosa por hallazgo y las "
        "capturas se incrustan en su página.", 52))
    s.append(P(
        "El nombre del archivo sigue el patrón `report-<id_proyecto>-<idioma>-<AAAAMMDD-HHMMSS>.pdf` y se "
        "guarda en `backend/data/reports/`. La cabecera de cada página muestra el programa y el pie "
        "indica «Página X de Y», la marca CONFIDENCIAL y la fecha de generación. En el ejemplo de "
        "docs/ puedes ver el resultado completo con dos hallazgos.", "body"))
    s.append(callout(
        "Si el PDF no incluye tus capturas",
        "Comprueba que (1) las capturas se subieron al hallazgo correcto en **Evidencia visual**, "
        "(2) el hallazgo está marcado al generar el PDF y (3) el archivo de imagen sigue existiendo "
        "en `backend/data/screenshots/`. Las capturas no se incrustan en la guía de reproducción: van "
        "en la sección de evidencia visual del hallazgo.", "info"))
    s.append(callout(
        "Reportes narrativos, con tu apodo y portada",
        "El **resumen ejecutivo** lo redacta el modelo con **voz humana** (en primera persona y sin "
        "muletillas de IA), para que no parezca generado automáticamente. La **portada** lleva el "
        "nombre del proyecto y tu **apodo** (configúralo en Ajustes → «Tu apodo / handle»; por "
        "defecto `d1ngirhack`). Además, cada PDF se copia automáticamente a "
        "`Proyectos/<nombre>/reportes/` para que lo tengas ordenado junto al proyecto.", "tip"))
    s.append(PageBreak())
    return s


def sec_14() -> list:
    s = list(H1("14. Envío del reporte y seguimiento"))
    s.append(P(
        "BugBounty AI **no envía reportes automáticamente** a las plataformas. Genera el PDF y las "
        "capturas, y tú los adjuntas en la plataforma del programa siguiendo sus reglas. Esto es "
        "intencionado: cada plataforma tiene su formulario, requisitos de identidad y política.", "lead"))
    s.append(H2("14.1 Enviar a The Hackers Labs en Secur0"))
    s.append(table(
        ["Paso", "Qué hacer en Secur0"],
        [["1. Abrir el programa", "Entra en `https://app.secur0.com/programs/vdp/The%20Hackers%20Labs"
          "#details` con tu cuenta de Secur0."],
         ["2. Pulsar Start report", "En la página del programa, pulsa el botón **Start report** para abrir "
          "el formulario de envío de informe."],
         ["3. Rellenar el informe", "Título claro; severidad y vector CVSS; activo afectado (ruta del "
          "archivo o del laboratorio dentro del repositorio); descripción; pasos para reproducir; impacto; "
          "evidencia; remediación propuesta; referencias (CWE/OWASP)."],
         ["4. Adjuntar el PDF y las capturas", "Sube el PDF generado en **📄 Reportes PDF** (español) y, si "
          "el formulario lo permite, las capturas individuales como apoyo. El PDF ya las incluye."],
         ["5. Cumplir los requisitos de participación", "Usa tu alias `[alias]@imnotahacker.com` y, cuando "
          "proceda, el User-Agent `Secur0-[username]-[user-agent]` y la cabecera "
          "`X-Secur0-Username: [username]`. No incluyas datos sensibles innecesarios."],
         ["6. Revisar NDA y política", "Confirma que el informe cumple el NDA con Secur0 y la política de "
          "divulgación coordinada (remediación ideal en 90 días). No publiques nada sin autorización "
          "previa por escrito."],
         ["7. Enviar y hacer seguimiento", "Envía el reporte y guarda el identificador. El triage puede "
          "tardar semanas (media histórica 323.2 h). Actualiza el estado del hallazgo en la app a "
          "**reported** y luego a **accepted**, **rejected**, **duplicate** o **informative**."]],
        [43 * mm, 131 * mm]))
    s.append(Spacer(1, 2 * mm))
    s.append(callout(
        "Si el fallo afecta a terceros",
        "La política de The Hackers Labs indica que, si la vulnerabilidad afecta a terceros, debe "
        "notificarse a INCIBE en `incidencias@incibe-cert.es`. Coordina siempre con el programa antes "
        "de contactar a terceros y no divulgues información no pública.", "warn"))

    s.append(H2("14.2 Envío en otras plataformas (HackerOne, Bugcrowd, Intigriti…)"))
    s.extend(bullets([
        "Abre el programa en la plataforma, pulsa **Report / Submit vulnerability** y elige el tipo de "
        "debilidad que corresponda.",
        "Copia el contenido del PDF a los campos del formulario (título, severidad, activo, descripción, "
        "pasos, impacto, remediación) y adjunta el PDF como documento de soporte si la plataforma lo "
        "permite.",
        "Ajusta el idioma: **inglés** en la mayoría de plataformas internacionales; **español** solo si "
        "el programa lo acepta explícitamente.",
        "Marca el hallazgo como **reported** en la app en cuanto lo envíes y anota el número de reporte "
        "en la descripción o en tus notas.",
        "Respeta el embargo y los plazos de divulgación coordinada del programa.",
    ]))
    s.append(H2("14.3 Estados del hallazgo en la app"))
    s.append(table(
        ["Estado", "Significado"],
        [["draft", "Borrador: aún se está documentando o falta evidencia."],
         ["verified", "Reproducido y verificado localmente; listo para reportar."],
         ["reported", "Enviado a la plataforma; en espera de triage."],
         ["accepted", "El programa lo ha aceptado como vulnerabilidad válida."],
         ["rejected", "El programa lo ha rechazado (revisa el motivo y ajusta tu metodología)."],
         ["duplicate", "Ya estaba reportado por otro investigador."],
         ["informative", "Aceptado como información sin impacto de seguridad suficiente."]],
        [28 * mm, 146 * mm]))
    s.append(PageBreak())
    return s


def sec_15() -> list:
    s = list(H1("15. Buenas prácticas, legalidad y seguridad"))
    s.append(P(
        "La herramienta está diseñada para ayudarte a cumplir las reglas; la responsabilidad final "
        "es tuya. Estas son las prácticas que debes aplicar en todos los programas.", "lead"))
    s.append(H2("15.1 Antes de probar"))
    s.extend(checks([
        "Lee la política completa del programa: alcance, exclusiones, acciones prohibidas, tipos de "
        "vulnerabilidad aceptados, requisitos de identificación, NDA y plazos.",
        "Verifica que cada activo está in scope y que no aparece en out of scope. Usa el probador de "
        "scope de la app.",
        "Usa exclusivamente cuentas de prueba propias o cuentas proporcionadas por el programa.",
        "Comprueba los requisitos de identificación en tus interacciones (alias de email, User-Agent, "
        "cabeceras).",
        "Define un límite de tasa y evita escaneos ruidosos o intrusivos; empieza por pruebas manuales "
        "y de bajo impacto.",
    ]))
    s.append(H2("15.2 Durante las pruebas"))
    s.extend(checks([
        "Aplica el principio de proporcionalidad: el mínimo acceso necesario para demostrar el fallo.",
        "Nunca ejecutes acciones destructivas: no copies, alteres ni borres datos; no instales malware; "
        "no hagas DDoS, fuerza bruta, ingeniería social ni phishing.",
        "No exfiltres datos reales. Si encuentras PII, PHI, tarjetas u otra información sensible, "
        "detente y notifica de inmediato al programa.",
        "Guarda evidencia mínima: URL exacta, petición/respuesta, marca de tiempo y capturas con datos "
        "sensibles tapados.",
        "Evita tocar sistemas de terceros o cadenas de suministro fuera del alcance.",
    ]))
    s.append(H2("15.3 En la documentación y el envío"))
    s.extend(checks([
        "Redacta pasos reproducibles y un impacto realista; no infles la severidad.",
        "Incluye capturas claras por paso, con la URL, el payload y el resultado visible.",
        "No pegues secretos completos ni datos personales en el reporte; usa fragmentos redactados.",
        "Adjunta el PDF en inglés salvo que el programa acepte otro idioma.",
        "Respeta el NDA y los plazos de divulgación coordinada; no publiques antes de la fecha acordada.",
    ]))
    s.append(H2("15.4 Seguridad de la propia plataforma"))
    s.extend(checks([
        "Tu API key de IA se guarda localmente en la base de datos de la app. No la compartas ni la "
        "subas a repositorios.",
        "Haz copia de seguridad de `backend/data/` antes de actualizar o borrar proyectos.",
        "No expongas el backend a Internet sin autenticación: está pensado para uso local.",
        "Revisa las capturas antes de subirlas para no filtrar información de tu propia sesión o de "
        "terceros.",
        "Mantén las herramientas de recon actualizadas y descarga solo de fuentes oficiales.",
    ]))
    s.append(callout(
        "Aprendizaje continuo",
        "El bug bounty es un ejercicio de criterio: leer la política, entender el impacto y comunicar "
        "con claridad vale tanto como encontrar el fallo. Si un hallazgo se rechaza, analiza el motivo "
        "y mejora el siguiente.", "tip"))
    s.append(PageBreak())
    return s


def sec_16() -> list:
    s = list(H1("16. Solución de problemas (FAQ)"))
    s.append(P("Problemas habituales y cómo resolverlos.", "lead"))
    s.append(table(
        ["Problema", "Causa probable", "Solución"],
        [["El escaneo bloquea todos los comandos",
          "El objetivo no está en in-scope o aparece en out-of-scope.",
          "Revisa **Scope**: tipo y valor del activo, y usa **Probar el scope**. Añade el activo solo si "
          "el programa lo autoriza."],
         ["Salen pasos manuales aunque la herramienta está instalada",
          "La app no puede hacerla cumplir el scope, las cabeceras o la velocidad.",
          "Lee el motivo en la ventana **Te toca a ti** y decide si la ejecutas tú o la omites."],
         ["No puedo lanzar escaneos sobre un repositorio GitHub",
          "El repositorio se clasifica como **Otro activo** y no autoriza escaneo de red.",
          "Es el comportamiento correcto. Documenta el repo en Scope y trabaja con revisión manual y "
          "Metodología."],
         ["Las herramientas aparecen como no instaladas",
          "No están en el PATH del usuario que ejecuta el backend.",
          "En Kali instálalas en `~/.local/bin` o `~/go/bin`; comprueba en Ajustes y reinicia el backend. "
          "Si no puedes instalarlas, usa los pasos manuales con guía."],
         ["La IA no responde o da error",
          "API key, modelo o Base URL incorrectos; sin conexión.",
          "Ve a **Ajustes**, pulsa **Probar conexión** y corrige los datos. Sin IA la app sigue funcionando "
          "con metodología y guías fallback."],
         ["Ollama: «No se puede conectar»",
          "El servicio de Ollama no está en marcha o la Base URL no es correcta.",
          "Ejecuta `ollama serve` en una terminal (o reinicia el servicio) y comprueba "
          "`curl http://localhost:11434/api/tags`. En Ajustes usa `http://localhost:11434` sin `/v1`."],
         ["Ollama: «no tiene el modelo …»",
          "El modelo escrito en Ajustes no está descargado (o el nombre no es exacto).",
          "Descárgalo con `ollama pull NOMBRE` (p. ej. `ollama pull qwen3.5:4b`), consulta `ollama list` "
          "o pulsa **🔍 Detectar modelos instalados** y elige uno de la lista."],
         ["Ollama tarda mucho o se queda sin memoria",
          "El modelo es demasiado grande para la RAM/VRAM disponible.",
          "Usa un modelo más ligero (qwen3.5:2b o 4b, llama3.2:3b, gemma3:4b) o cierra otras aplicaciones "
          "que consuman memoria. Con GPU, instala los drivers y comprueba `ollama ps`."],
         ["La guía de reproducción no menciona capturas",
          "Se creó manualmente sin campos de captura.",
          "Pulsa **🧠 Generar guía paso a paso** o edita los pasos y rellena **📷 Captura que hay que tomar "
          "en este paso**. La generación rellena automáticamente las que falten."],
         ["Una captura es rechazada al subirla",
          "Formato no soportado, archivo corrupto, supera 10 MB o ya hay 12 capturas.",
          "Convierte a PNG/JPG/WEBP, reduce el tamaño o elimina alguna captura antigua. La app valida con "
          "Pillow que sea una imagen real."],
         ["El PDF no muestra las capturas",
          "No se subieron al hallazgo o el hallazgo no estaba seleccionado.",
          "Sube las capturas en **Evidencia visual**, guarda el pie de foto y genera el PDF con ese hallazgo "
          "marcado."],
         ["No aparece el reporte en la lista",
          "La lista aún no se ha refrescado o se generó para otro proyecto.",
          "Recarga la pestaña Reportes PDF y comprueba la carpeta `backend/data/reports/`. Cada archivo "
          "incluye el id del proyecto en el nombre."],
         ["El botón Guía de uso (PDF) devuelve 404",
          "El PDF no se ha generado todavía o falta la carpeta `docs/`.",
          "Ejecuta `backend/.venv/bin/python backend/scripts/build_user_guide.py` y recarga la página. El "
          "PDF queda en `docs/Guia-Uso-BugBounty-AI.pdf`."],
         ["Error al abrir http://localhost:8000 en otra ruta",
          "El backend sirve el frontend compilado con fallback SPA.",
          "Recarga con Ctrl+F5; asegúrate de que `frontend/dist` existe tras `npm run build` y de que el "
          "backend se reinició después del build."],
         ["El puerto 8000 está ocupado",
          "Otro proceso lo usa.",
          "Arranca con `--port 8001` y accede a esa URL, o detén el proceso anterior."],
         ["La app va lenta o se bloquea con el escaneo",
          "Herramientas lentas o timeout alto.",
          "Pulsa **⏹ Parar escaneo**, reduce el **timeout por comando** en Ajustes, desmarca fases ruidosas o lanza escaneos más "
          "pequeños."]],
        [44 * mm, 52 * mm, 78 * mm], font="td_small"))
    s.append(PageBreak())
    return s


def sec_recursos() -> list:
    data = load_resources()
    arsenal = data.get("arsenal", {})
    bugh = data.get("bughunter", {})
    cats = arsenal.get("categories", [])
    tool_count = arsenal.get("tool_count", 0)
    skill_count = bugh.get("skill_count", 0)
    command_count = bugh.get("command_count", 0)

    s = list(H1("17. Recursos: arsenal de herramientas y skills"))
    s.append(P(
        "La pestaña **📚 Recursos** del menú lateral reúne un catálogo curado de la comunidad para "
        "ayudarte a elegir la herramienta y la técnica adecuadas en cada fase, y para profundizar "
        "por tipo de vulnerabilidad. Es buscable por nombre, descripción o categoría, y cada "
        "herramienta enlaza a su repositorio.", "lead"))

    s.append(callout(
        "Qué incluye",
        f"• **Arsenal de {tool_count} herramientas** (de **awesome-bugbounty-tools**) organizadas por "
        "fase y tipo de vulnerabilidad: recon, explotación y misceláneo.\n"
        f"• **{skill_count} skills + {command_count} comandos** de **Claude BugHunter**: técnicas de "
        "caza por clase de vulnerabilidad construidas a partir de cientos de reportes divulgados.",
        "info"))
    s.append(figure(
        "17-resources.png",
        "Pestaña **Recursos**: pestañas Arsenal de herramientas / Claude BugHunter, buscador y el "
        "catálogo por categorías (recon, explotación, misc.) con el número de herramientas de cada "
        "grupo. Cada grupo se despliega para ver las herramientas con su descripción y enlace."))

    # Resumen por categoría de alto nivel.
    cat_rows = []
    for c in cats:
        groups = c.get("groups", [])
        n_tools = sum(len(g.get("tools", [])) for g in groups)
        examples = []
        for g in groups:
            for t in g.get("tools", []):
                examples.append(t["name"])
        cat_rows.append([c.get("category", ""), str(len(groups)), str(n_tools),
                         ", ".join(examples[:5]) + ("…" if len(examples) > 5 else "")])
    if cat_rows:
        s.append(H2("Arsenal por categoría"))
        s.append(table(["Categoría", "Grupos", "Herramientas", "Ejemplos"], cat_rows,
                       [34 * mm, 18 * mm, 26 * mm, 96 * mm], font="td_small",
                       align_center=(1, 2)))

    # Herramientas por tipo de vulnerabilidad (grupos de la categoría Exploitation).
    expl = next((c for c in cats if c.get("category", "").lower().startswith("exploit")), None)
    if expl:
        vrows = []
        for g in expl.get("groups", []):
            tools_g = g.get("tools", [])
            names = ", ".join(t["name"] for t in tools_g[:4])
            if len(tools_g) > 4:
                names += f" (+{len(tools_g) - 4})"
            vrows.append([g.get("group", ""), str(len(tools_g)), names])
        if vrows:
            s.append(H2("Herramientas por tipo de vulnerabilidad"))
            s.append(table(["Clase / técnica", "Nº", "Herramientas destacadas"], vrows,
                           [52 * mm, 14 * mm, 108 * mm], font="td_small", align_center=(1,)))

    # Técnicas de caza (hunt-*) con nº de reportes.
    hunts = [sk for sk in bugh.get("skills", []) if str(sk.get("name", "")).startswith("hunt-")]
    if hunts:
        s.append(PageBreak())
        s.append(H2("Técnicas de caza por clase (Claude BugHunter)"))
        s.append(P(
            "Cada skill condensa patrones de detección, payloads y plantillas de cadena extraídos de "
            "reportes públicos. En Claude Code se cargan solas por tema; aquí sirven como índice de "
            "qué mirar en cada clase de fallo.", "body"))
        hrows = []
        for sk in hunts[:30]:
            desc = re.sub(r"\s+", " ", sk.get("desc", "")).strip()
            desc = desc.split(". ")[0]
            if len(desc) > 150:
                desc = desc[:150].rsplit(" ", 1)[0] + "…"
            hrows.append([sk.get("name", ""), str(sk.get("reports") or "—"), desc])
        s.append(table(["Skill", "Reportes", "Para qué sirve"], hrows,
                       [38 * mm, 18 * mm, 118 * mm], font="td_small", align_center=(1,)))
        if len(hunts) > 30:
            s.append(P(f"…y {len(hunts) - 30} skills más (framework, enterprise, recon, OSINT, "
                       "reporting), todas listadas y buscables en la pestaña Recursos.", "small"))

    s.append(H2("La IA de la plataforma usa este conocimiento"))
    s.append(P(
        "Cuando configuras un proveedor de IA (Ajustes), la plataforma inyecta este catálogo como "
        "**base de conocimiento** en su razonamiento: al **planificar** el escaneo, al proponer "
        "**hipótesis de ataque** en el triaje, al **analizar** las salidas y al **generar la guía "
        "de reproducción**. Así elige mejor la técnica y nombra la herramienta adecuada en cada "
        "paso, incluso para acciones manuales.", "body"))
    s.append(callout(
        "Seguridad: el conocimiento no amplía lo que se ejecuta",
        "La base de conocimiento solo guía el **razonamiento** de la IA. El **ejecutor automático** "
        "sigue corriendo únicamente las herramientas del registro interno de la app y valida cada "
        "objetivo contra el scope antes de ejecutar. Las demás herramientas del arsenal se proponen "
        "como pasos **manuales** que tú ejecutas con criterio y autorización.", "warn"))

    s.append(callout(
        "Créditos y licencias",
        f"Arsenal: **awesome-bugbounty-tools** de {arsenal.get('author', 'vavkamil y colaboradores')} "
        f"({arsenal.get('license', 'CC0-1.0')}). "
        f"Skills: **Claude BugHunter** de {bugh.get('author', 'Sachin Sharma (elementalsouls)')} "
        f"({bugh.get('license', 'MIT')}). Todo el crédito es de sus autores; aquí solo se muestran "
        "enlazados y buscables. Para regenerar el catálogo, clona ambos repos y ejecuta "
        "`backend/scripts/build_resources.py`.", "tip"))
    s.append(PageBreak())
    return s


def sec_17() -> list:
    s = list(H1("18. Anexos y referencias"))
    s.append(H2("Anexo A — Checklist final antes de enviar un reporte"))
    s.extend(checks([
        "El activo está dentro del scope y no aparece en ninguna exclusión.",
        "He leído y respeto las reglas, acciones prohibidas y tipos de vulnerabilidad excluidos del programa.",
        "Usé solo cuentas de prueba propias y el mínimo acceso necesario; no causé daño ni interrupción.",
        "El hallazgo tiene título claro, descripción precisa, impacto realista y remediación concreta.",
        "Cada paso de reproducción tiene título, detalle, comando exacto (si aplica) y una instrucción de captura.",
        "Cada paso relevante tiene al menos una captura subida en **Evidencia visual**, con pie de foto y paso asociado.",
        "Las capturas muestran URL, entrada/payload, resultado y referencia de cuenta o fecha; los datos sensibles están tapados.",
        "La puntuación CVSS v3.1 se calculó con el vector y su desglose es coherente con el impacto explicado.",
        "El CWE y las referencias son correctos.",
        "El estado del hallazgo es **verified** (o el adecuado) antes de enviarlo.",
        "El PDF se generó con el hallazgo incluido y se revisó antes de adjuntarlo.",
        "El idioma del PDF es el aceptado por el programa (inglés por defecto; español para The Hackers Labs / Secur0).",
        "Se cumplen los requisitos de identificación y el NDA/plazo de divulgación del programa.",
        "El reporte se envió desde la plataforma y el hallazgo se marcó como **reported**.",
    ]))

    s.append(H2("Anexo B — Glosario"))
    s.append(table(
        ["Término", "Significado"],
        [["Bug bounty", "Programa que recompensa económicamente el descubrimiento responsable de vulnerabilidades."],
         ["VDP", "Vulnerability Disclosure Program: programa de divulgación de vulnerabilidades, normalmente sin recompensa."],
         ["Scope", "Alcance autorizado: activos dentro (in scope) y fuera (out of scope) del programa."],
         ["Safe Harbor", "Compromiso del programa de no emprender acciones legales contra investigaciones de buena fe."],
         ["NDA", "Acuerdo de confidencialidad que obliga a no divulgar información no pública."],
         ["Divulgación coordinada", "Plazo acordado para corregir el fallo antes de hacerlo público."],
         ["Triaje", "Proceso por el que el programa revisa, valida y clasifica un reporte."],
         ["PoC", "Prueba de concepto: pasos mínimos que demuestran la vulnerabilidad."],
         ["CVSS", "Common Vulnerability Scoring System (v3.1): estándar para puntuar severidad."],
         ["CWE", "Common Weakness Enumeration: catálogo de tipos de debilidad (p. ej. CWE-79 XSS)."],
         ["OWASP WSTG", "Guía de pruebas de seguridad web de OWASP; base de los checklists de la app."],
         ["IDOR / BOLA", "Insecure Direct Object Reference / Broken Object Level Authorization: acceso a objetos ajenos por falta de control de autorización."],
         ["SSRF", "Server-Side Request Forgery: forzar al servidor a realizar peticiones no previstas."],
         ["XSS", "Cross-Site Scripting: ejecución de scripts en el navegador de la víctima."],
         ["Hardening", "Buenas prácticas de configuración y endurecimiento; a menudo fuera de alcance en VDP."],
         ["INCIBE", "Instituto Nacional de Ciberseguridad (España); receptor de notificaciones cuando un fallo afecta a terceros."]],
        [38 * mm, 136 * mm]))

    s.append(H2("Anexo C — Referencias y enlaces útiles"))
    refs = [
        ("Programa The Hackers Labs — VDP (Secur0)",
         "https://app.secur0.com/programs/vdp/The%20Hackers%20Labs#details"),
        ("Repositorio TheHackersLabs-Academy",
         "https://github.com/CuriosidadesDeHackers/TheHackersLabs-Academy"),
        ("Especificación CVSS v3.1 (FIRST)", "https://www.first.org/cvss/v3-1/specification"),
        ("Calculadora CVSS v3.1 oficial (FIRST)", "https://www.first.org/cvss/calculator/3.1"),
        ("OWASP Web Security Testing Guide", "https://owasp.org/www-project-web-security-testing-guide/"),
        ("OWASP Cheat Sheet Series", "https://cheatsheetseries.owasp.org/"),
        ("CWE — Common Weakness Enumeration", "https://cwe.mitre.org/"),
        ("INCIBE — Instituto Nacional de Ciberseguridad", "https://www.incibe.es/"),
    ]
    for label, url in refs:
        s.append(Paragraph(
            f"• <b>{escape(label)}</b>: <link href=\"{escape(url, quote=True)}\"><font color=\"{LINK_COLOR}\">"
            f"{escape(url)}</font></link>", S["body"]))
    s.append(Spacer(1, 3 * mm))
    s.append(callout(
        "Recuerda",
        "Esta guía describe el uso de una herramienta local de apoyo. Antes de probar cualquier activo, "
        "lee la política del programa y confirma que está autorizado. Si tienes dudas sobre un activo o "
        "un tipo de prueba, no lo hagas y consulta con el programa.", "info"))
    s.append(Spacer(1, 5 * mm))
    s.append(Paragraph(
        f"Guía generada con BugBounty AI · {date.today().strftime('%d/%m/%Y')} · "
        "Capturas reales de la aplicación y del reporte de ejemplo.", S["small"]))
    return s


# --------------------------------------------------------------------------- build
def build():
    if not ASSETS.exists():
        raise SystemExit(f"No se encuentran las capturas en {ASSETS}")
    doc = GuideDoc(str(OUTPUT))
    story = []
    story += cover()
    story += toc_page()
    for section in (sec_1, sec_2, sec_3, sec_4, sec_5, sec_6, sec_7, sec_8, sec_9,
                    sec_10, sec_11, sec_12, sec_13, sec_14, sec_15, sec_16,
                    sec_recursos, sec_17):
        story += section()

    def canvas_factory(*args, **kwargs):
        return NumberedCanvas(*args, sections=doc.sections, **kwargs)

    doc.multiBuild(story, canvasmaker=canvas_factory)
    return OUTPUT


if __name__ == "__main__":
    path = build()
    print(f"Guía generada: {path} ({path.stat().st_size / 1024:.1f} KB)")
