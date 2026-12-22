#!/usr/bin/env python3
"""Genera docs/Guia-Profesional-Para-Tontos.pdf

Guía de BugBounty AI para principiantes absolutos ("para tontos"):
- Qué es y para qué sirve
- Requisitos
- Instalación paso a paso
- Cómo crear tu primer proyecto (scope)
- Cómo lanzar un escaneo (solo dentro del scope)
- Cómo usar la metodología (Burp, dos cuentas, checklists WSTG)
- Cómo crear y reproducir hallazgos
- Cómo saber si merece la pena enviar (P1-P5, pago orientativo)
- Cómo generar el reporte PDF
- Ejemplos concretos con comandos y qué esperar
- Reglas de oro (scope, ética, legalidad)

Uso:
    backend/.venv/bin/python backend/scripts/build_guide_tontos.py
"""
from __future__ import annotations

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

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "docs" / "guia-assets"
OUTPUT = ROOT / "docs" / "Guia-Profesional-Para-Tontos.pdf"

NAVY = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748b")
BORDER = colors.HexColor("#cbd5e1")
LIGHT = colors.HexColor("#f1f5f9")
TEAL = colors.HexColor("#14b892")
TEAL_BG = colors.HexColor("#ecfdf5")
AMBER = colors.HexColor("#d97706")
AMBER_BG = colors.HexColor("#fffbeb")
RED = colors.HexColor("#dc2626")
RED_BG = colors.HexColor("#fef2f2")
GREEN = colors.HexColor("#16a34a")

WIDTH, HEIGHT = A4
MARGIN = 16 * mm
CONTENT_W = WIDTH - 2 * MARGIN

# --------------------------------------------------------------------------- fonts
def _find(names):
    import os
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-BoldOblique.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    ]
    out = []
    for n in names:
        p = next((c for c in candidates if n in c and Path(c).exists()), None)
        out.append(str(p) if p else None)
    return out

fonts = _find(["DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf",
               "DejaVuSans-BoldOblique.ttf", "DejaVuSansMono.ttf", "DejaVuSansMono-Bold.ttf"])
if all(fonts):
    pdfmetrics.registerFont(TTFont("DVS", fonts[0]))
    pdfmetrics.registerFont(TTFont("DVS-B", fonts[1]))
    pdfmetrics.registerFont(TTFont("DVS-I", fonts[2]))
    pdfmetrics.registerFont(TTFont("DVS-BI", fonts[3]))
    pdfmetrics.registerFont(TTFont("DVS-M", fonts[4]))
    pdfmetrics.registerFont(TTFont("DVS-MB", fonts[5]))
    pdfmetrics.registerFontFamily("DVS", normal="DVS", bold="DVS-B",
                                  italic="DVS-I", boldItalic="DVS-BI")
    FAMILY = "DVS"
    MONO = "DVS-M"
    MONOB = "DVS-MB"
else:
    FAMILY = "Helvetica"
    MONO = "Courier"
    MONOB = "Courier-Bold"

# --------------------------------------------------------------------------- styles
def st(name, **kw):
    base = dict(fontName=FAMILY, fontSize=10, leading=14, textColor=SLATE,
                spaceAfter=6, alignment=TA_LEFT)
    base.update(kw)
    return ParagraphStyle(name, **base)

S_TITLE = st("title", fontName="DVS-B", fontSize=26, leading=32, textColor=NAVY,
             spaceAfter=4)
S_SUB = st("sub", fontSize=12, leading=16, textColor=MUTED, spaceAfter=2)
S_H1 = st("h1", fontName="DVS-B", fontSize=15, leading=19, textColor=NAVY,
          spaceBefore=14, spaceAfter=6, keepWithNext=1)
S_H2 = st("h2", fontName="DVS-B", fontSize=12, leading=15, textColor=SLATE,
          spaceBefore=10, spaceAfter=4, keepWithNext=1)
S_BODY = st("body", spaceAfter=6)
S_BODY_C = st("bodyc", alignment=TA_CENTER, spaceAfter=6)
S_BULLET = st("bullet", leftIndent=10, bulletIndent=2, spaceAfter=3)
S_CODE = st("code", fontName=MONO, fontSize=8.5, leading=11, textColor=NAVY,
            backColor=LIGHT, borderColor=BORDER, borderWidth=0.5, borderPadding=6,
            spaceBefore=4, spaceAfter=6)
S_CODE_TIP = st("codetip", fontSize=8.5, leading=11, textColor=MUTED,
                spaceBefore=2, spaceAfter=8)
S_TIP = st("tip", fontSize=9, leading=12, textColor=TEAL, spaceBefore=2,
           spaceAfter=6, backColor=TEAL_BG, borderColor=TEAL, borderWidth=0.5,
           borderPadding=6, leftIndent=8, rightIndent=8)
S_WARN = st("warn", fontSize=9, leading=12, textColor=RED, spaceBefore=2,
            spaceAfter=6, backColor=RED_BG, borderColor=RED, borderWidth=0.5,
            borderPadding=6, leftIndent=8, rightIndent=8)
S_TABLE_H = st("tableh", fontName="DVS-B", fontSize=8.5, leading=10,
               textColor=colors.white)
S_TABLE_C = st("tablec", fontSize=8.5, leading=10, textColor=SLATE)
S_STEP = st("step", fontName="DVS-B", fontSize=11, leading=14, textColor=TEAL,
            spaceBefore=8, spaceAfter=3, keepWithNext=1)

# --------------------------------------------------------------------------- helpers
def P(text, style=S_BODY):
    return Paragraph(text, style)

def B(text, style=S_BULLET):
    return Paragraph(f"<bullet>•</bullet>{text}", style)

def CODE(text):
    return XPreformatted(escape(text), S_CODE)

def TIP(text):
    return Paragraph(text, S_TIP)

def WARN(text):
    return Paragraph(text, S_WARN)

def SECTION(num, title):
    return KeepTogether([
        Paragraph(f"PASO {num}", S_H1),
        Paragraph(title, st("subh", fontName="DVS-B", fontSize=13, leading=17,
                            textColor=TEAL, spaceAfter=8)),
        HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8),
    ])

def table(header, rows, widths=None):
    data = [[Paragraph(h, S_TABLE_H) for h in header]]
    for r in rows:
        data.append([Paragraph(c, S_TABLE_C) if not c.startswith("<b>") else
                     Paragraph(c, st("tcb", fontName="DVS-B", fontSize=8.5,
                                     leading=10, textColor=SLATE)) for c in r])
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
    ]))
    return t

class DocCanvas(pdfcanvas.Canvas):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._saved = []

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self.draw_chrome(total)
            super().showPage()
        super().save()

    def draw_chrome(self, total):
        # header band
        self.setFillColor(NAVY)
        self.rect(0, HEIGHT - 10 * mm, WIDTH, 10 * mm, stroke=0, fill=1)
        self.setFillColor(colors.white)
        self.setFont("DVS-B", 9)
        self.drawString(16 * mm, HEIGHT - 6.5 * mm, "BugBounty AI — Guía para principiantes")
        self.setFont("DVS", 7.5)
        self.drawRightString(WIDTH - 16 * mm, HEIGHT - 6.5 * mm,
                             "Solo para programas autorizados")
        # footer
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.5)
        self.line(16 * mm, 14 * mm, WIDTH - 16 * mm, 14 * mm)
        self.setFillColor(MUTED)
        self.setFont("DVS", 7.5)
        self.drawString(16 * mm, 10 * mm, "BugBounty AI · Guía paso a paso")
        self.drawRightString(WIDTH - 16 * mm, 10 * mm, f"Página {self._pageNumber} de {total}")

# --------------------------------------------------------------------------- content
def build():
    doc = SimpleDocTemplate(str(OUTPUT), pagesize=A4,
                            leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title="BugBounty AI — Guía para principiantes",
                            author="BugBounty AI")
    story = []

    # ============ PORTADA ============
    story.append(Spacer(1, 20 * mm))
    story.append(Paragraph("🛡️ BugBounty AI", S_TITLE))
    story.append(Paragraph("Guía de uso para principiantes absolutos", st("subtitle2",
        fontSize=15, leading=20, textColor=SLATE, spaceAfter=10)))
    story.append(HRFlowable(width="60%", thickness=2, color=TEAL, spaceAfter=14))
    story.append(Paragraph(
        "Esta guía te lleva de la mano, paso a paso, desde que instalas el programa hasta que "
        "generas tu primer reporte PDF. No necesitas ser experto: solo saber copiar y pegar, "
        "y tener permiso para probar el programa que elijas.", S_BODY))
    story.append(Spacer(1, 8 * mm))
    story.append(WARN(
        "<b>Regla de oro:</b> solo úsalo en programas de bug bounty donde tengas autorización "
        "escrita (HackerOne, Bugcrowd, Intigriti, YesWeHack, VDP, etc.) o en sistemas que "
        "tú posees. Nunca ataques sistemas ajenos sin permiso. El programa bloquea técnicamente "
        "cualquier comando que salga del alcance (scope), pero tú eres responsable de respetarlo."))
    story.append(PageBreak())

    # ============ ÍNDICE ============
    story.append(Paragraph("Contenido", S_H1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    toc = [
        ("1", "Qué es BugBounty AI y para qué sirve"),
        ("2", "Qué necesitas (requisitos)"),
        ("3", "Instalación paso a paso"),
        ("4", "Levantar los servidores por primera vez"),
        ("5", "Crear tu primer proyecto y definir el alcance (scope)"),
        ("6", "Lanzar un escaneo automático (solo in-scope)"),
        ("7", "Metodología manual: Burp Suite, dos cuentas y checklists WSTG"),
        ("8", "Crear un hallazgo y reproducirlo paso a paso"),
        ("9", "¿Merece la pena enviarlo? (P1-P5 y pago orientativo)"),
        ("10", "Generar el reporte PDF y enviarlo al programa"),
        ("11", "Ejemplos concretos con comandos y qué esperar"),
        ("12", "Glosario rápido y reglas de oro"),
    ]
    for num, t in toc:
        story.append(Paragraph(f"<b>{num}.</b>&nbsp;&nbsp;{t}", S_BULLET))
    story.append(PageBreak())

    # ============ 1 ============
    story.append(SECTION(1, "Qué es BugBounty AI y para qué sirve"))
    story.append(P(
        "BugBounty AI es una herramienta que te ayuda a buscar, reproducir y reportar "
        "vulnerabilidades en programas de <b>bug bounty</b> (recompensas por encontrar fallos de "
        "seguridad). Piensa en ella como un cuaderno inteligente que te dice qué probar, cómo "
        "probarlo, si merece la pena reportarlo y cuánto podrían pagarte."))
    story.append(B("Busca vulnerabilidades solo dentro del alcance autorizado (scope)."))
    story.append(B("Te genera guías paso a paso ('masticadas') para reproducir cada fallo con Burp Suite."))
    story.append(B("Te dice si un hallazgo merece enviarse y cuánto podrían pagarte (P1 a P5)."))
    story.append(B("Genera el reporte PDF listo para enviar al programa."))
    story.append(Spacer(1, 4 * mm))
    story.append(WARN(
        "<b>Importante:</b> esta herramienta no hackea por ti sola. Tú decides qué probar, tú "
        "ejecutas los comandos y tú asumes la responsabilidad legal de respetar el alcance."))

    # ============ 2 ============
    story.append(SECTION(2, "Qué necesitas (requisitos)"))
    story.append(P("Antes de instalar, asegúrate de tener:"))
    story.append(B("<b>Sistema operativo:</b> Linux (recomendado Kali Linux), macOS o Windows con WSL2."))
    story.append(B("<b>Python 3.10+</b> (el proyecto usa Python 3.14 en el entorno de desarrollo)."))
    story.append(B("<b>Node.js y npm</b> (para el frontend)."))
    story.append(B("<b>Burp Suite</b> (Community o Pro) para reproducir vulnerabilidades web."))
    story.append(B("<b>Dos cuentas de prueba propias</b> (una para atacante, otra para víctima)."))
    story.append(B("<b>Autorización escrita</b> del programa al que vas a atacar."))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP(
        "<b>Para tontos:</b> si usas Kali Linux, ya tienes Python y muchas herramientas. Si no, "
        "instala Python desde python.org y Node.js desde nodejs.org."))

    # ============ 3 ============
    story.append(SECTION(3, "Instalación paso a paso"))
    story.append(P("Abre una terminal y ejecuta lo siguiente:"))
    story.append(CODE("# 1. Clona el repositorio (si aún no lo tienes)"))
    story.append(CODE("git clone https://github.com/tu-usuario/bugbounty-ai.git"))
    story.append(CODE("cd bugbounty-ai"))
    story.append(Spacer(1, 2 * mm))
    story.append(CODE("# 2. Backend: crea el entorno virtual e instala dependencias"))
    story.append(CODE("cd backend"))
    story.append(CODE("python3 -m venv .venv"))
    story.append(CODE("source .venv/bin/activate"))
    story.append(CODE("pip install -r requirements.txt"))
    story.append(Spacer(1, 2 * mm))
    story.append(CODE("# 3. Frontend: instala dependencias de Node"))
    story.append(CODE("cd ../frontend"))
    story.append(CODE("npm install"))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP(
        "<b>¿Qué hace cada cosa?</b> El backend (Python) es el cerebro: valida el scope, ejecuta "
        "escaneos y genera guías. El frontend (React) es la pantalla que ves en el navegador."))

    # ============ 4 ============
    story.append(SECTION(4, "Levantar los servidores por primera vez"))
    story.append(P("Necesitas dos terminales abiertas al mismo tiempo."))
    story.append(B("<b>Terminal A — Backend:</b>"))
    story.append(CODE("cd backend"))
    story.append(CODE("source .venv/bin/activate"))
    story.append(CODE("uvicorn app.main:app --host 127.0.0.1 --port 8000"))
    story.append(B("<b>Terminal B — Frontend:</b>"))
    story.append(CODE("cd frontend"))
    story.append(CODE("PATH=/tmp/opencode/node/bin:$PATH npm run dev"))
    story.append(Spacer(1, 3 * mm))
    story.append(P(
        "Abre tu navegador y ve a <b>http://localhost:5173</b>. Deberías ver la pantalla de "
        "proyectos. El backend responde en <b>http://127.0.0.1:8000</b>."))
    story.append(TIP(
        "Si ves un error de puerto, cierra otros programas que usen el 8000 o el 5173 y vuelve a "
        "intentarlo."))

    # ============ 5 ============
    story.append(SECTION(5, "Crear tu primer proyecto y definir el alcance (scope)"))
    story.append(P(
        "Un proyecto representa un programa de bug bounty (por ejemplo, una empresa en "
        "HackerOne). Lo primero es decirle al programa qué está permitido probar y qué no."))
    story.append(B("Haz clic en <b>+ Nuevo proyecto</b>."))
    story.append(B("Rellena el nombre, la plataforma (HackerOne, Bugcrowd, etc.) y la URL del programa."))
    story.append(B("En <b>Scope (dentro del alcance)</b>, añade los dominios o URLs que sí puedes probar. Ejemplo: <code>*.ejemplo.com</code> o <code>https://api.ejemplo.com/v1</code>."))
    story.append(B("En <b>Fuera de alcance</b>, añade lo que NO debes tocar (por ejemplo, <code>admin.ejemplo.com</code> si el programa lo excluye)."))
    story.append(B("En <b>Reglas del programa</b>, pega lo que diga el programa sobre qué vulnerabilidades acepta y cuáles no."))
    story.append(B("Haz clic en <b>Guardar scope y reglas</b>."))
    story.append(Spacer(1, 3 * mm))
    story.append(WARN(
        "<b>Nunca pongas un dominio que no sea tuyo ni del programa autorizado.</b> Si te equivocas, "
        "el motor de bloqueo impedirá comandos hacia fuera, pero es mejor no arriesgarse."))

    # ============ 6 ============
    story.append(SECTION(6, "Lanzar un escaneo automático (solo in-scope)"))
    story.append(P(
        "El escaneo busca subdominios, puertos abiertos, tecnologías y posibles vulnerabilidades "
        "solo sobre lo que definiste en el scope."))
    story.append(B("Ve a la pestaña <b>🤖 Escaneos IA</b> de tu proyecto."))
    story.append(B("Elige las fases que quieres ejecutar (por defecto: recon, discovery, js, scan)."))
    story.append(B("Escribe un objetivo corto, por ejemplo: <i>Buscar fallos en la API de usuarios</i>."))
    story.append(B("Haz clic en <b>Lanzar escaneo</b>."))
    story.append(B("Espera a que termine. Verás los pasos ejecutados y sus salidas."))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP(
        "<b>Para tontos:</b> el escaneo nunca saldrá del scope. Si intentas escanear algo ajeno, el "
        "programa lo bloquea automáticamente."))

    # ============ 7 ============
    story.append(SECTION(7, "Metodología manual: Burp Suite, dos cuentas y checklists WSTG"))
    story.append(P(
        "El escaneo automático encuentra lo obvio. Los fallos mejor pagados (IDOR, fallos de "
        "autorización, lógica de negocio) suelen requerir prueba manual. Esta pestaña te guía."))
    story.append(B("Ve a la pestaña <b>🧭 Metodología</b>."))
    story.append(B("Haz clic en <b>Generar / actualizar triaje</b> para ver hipótesis de ataque ordenadas por probabilidad y pago."))
    story.append(B("Si quieres revisar sistemáticamente, haz clic en <b>Crear checklist</b> y elige el tipo de activo (API, web, etc.). Se genera una checklist OWASP WSTG con comandos listos."))
    story.append(Spacer(1, 3 * mm))
    story.append(P("<b>Si el fallo es web, necesitas Burp Suite:</b>", S_H2))
    story.append(B("Abre Burp Suite y ve a <b>Proxy > Proxy settings</b>. Confirma que el listener está en <code>127.0.0.1:8080</code>."))
    story.append(B("Configura el proxy de tu navegador (FoxyProxy o similar) para que use <code>127.0.0.1:8080</code>."))
    story.append(B("Instala el certificado CA de Burp: con el proxy activo, visita <code>http://burp</code> en el navegador y descarga e importa el certificado como autoridad de confianza."))
    story.append(B("En Burp, deja <b>Proxy > Intercept</b> en «Intercept is off» y navega normalmente; las peticiones aparecerán en <b>Proxy > HTTP history</b>."))
    story.append(Spacer(1, 3 * mm))
    story.append(P("<b>Si necesitas dos cuentas (IDOR, BFLA, etc.):</b>", S_H2))
    story.append(B("Usa dos perfiles de navegador independientes (no solo una ventana normal y otra de incógnito)."))
    story.append(B("Configura el proxy de Burp (127.0.0.1:8080) y el certificado CA en ambos perfiles."))
    story.append(B("Crea dos correos de prueba propios (por ejemplo, tuusuario+cuentaA@tudominio y tuusuario+cuentaB@tudominio)."))
    story.append(B("Regístrate y verifica el email en cada perfil. Anota email, usuario, ID, cookie/token de cada cuenta."))
    story.append(B("La <b>Cuenta A</b> es la del atacante; la <b>Cuenta B</b> es la víctima. Nunca uses cuentas de terceros reales."))

    # ============ 8 ============
    story.append(SECTION(8, "Crear un hallazgo y reproducirlo paso a paso"))
    story.append(P(
        "Cuando crees que encontraste algo, créalo como hallazgo para documentarlo y generar su "
        "guía de reproducción."))
    story.append(B("Ve a <b>🐞 Vulnerabilidades</b> y haz clic en <b>＋ Añadir manual</b>."))
    story.append(B("Rellena título, severidad, activo (URL dentro del scope), tipo de vulnerabilidad y descripción."))
    story.append(B("En <b>Pasos para recrearla</b>, añade cada paso: qué haces, el comando exacto y qué captura debes tomar."))
    story.append(B("En <b>Evidencia</b>, pega cualquier salida de terminal o capturas relevantes."))
    story.append(B("Haz clic en <b>🧠 Generar guía paso a paso</b> para que la IA redacte una guía detallada con Burp y las dos cuentas."))
    story.append(Spacer(1, 3 * mm))
    story.append(P("<b>Analizar la salida de un comando:</b>", S_H2))
    story.append(P(
        "En cada paso de reproducción hay un cuadro para pegar la salida de la terminal o de Burp. "
        "Pégala y pulsa <b>Analizar salida</b>. El programa te dirá si confirma o descarta el "
        "fallo, por qué, y qué hacer a continuación."))

    # ============ 9 ============
    story.append(SECTION(9, "¿Merece la pena enviarlo? (P1-P5 y pago orientativo)"))
    story.append(P(
        "Antes de escribir el reporte, el programa evalúa cada hallazgo y muestra una tarjeta "
        "<b>💰 ¿Merece la pena enviarlo?</b> con:"))
    story.append(B("<b>Recomendación:</b> ✅ Sí, envíalo / 🤔 Revísalo antes / 🚫 No lo envíes."))
    story.append(B("<b>Prioridad P1–P5:</b> P1 crítico, P2 alto, P3 medio, P4 bajo, P5 informativo."))
    story.append(B("<b>Pago orientativo:</b> rango aproximado en USD o EUR según la plataforma y la prioridad."))
    story.append(B("<b>Alcance:</b> si el activo está dentro o fuera del scope autorizado."))
    story.append(B("<b>Duplicados:</b> riesgo de que otro investigador ya lo haya reportado."))
    story.append(Spacer(1, 2 * mm))
    story.append(table(
        ["Prioridad", "Qué suele ser", "Pago orientativo (USD)"],
        [
            ["P1", "Crítico: RCE, toma de control, fuga masiva de datos", "$2.000 – $10.000"],
            ["P2", "Alto: acceso no autorizado relevante", "$1.000 – $5.000"],
            ["P3", "Medio: impacto limitado demostrable", "$500 – $2.000"],
            ["P4", "Bajo: fuga o cambio menor", "$100 – $1.000"],
            ["P5", "Informativo: sin impacto de seguridad", "$0 – $250"],
        ],
        widths=[22 * mm, 95 * mm, 63 * mm],
    ))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP(
        "<b>Los pagos son solo orientativos.</b> El pago real depende del programa, del impacto "
        "demostrado y de la decisión del equipo de triage. Un duplicado o un informativo no se "
        "suelen pagar."))

    # ============ 10 ============
    story.append(SECTION(10, "Generar el reporte PDF y enviarlo al programa"))
    story.append(P(
        "Cuando tengas hallazgos verificados, genera el reporte final para enviarlo al programa."))
    story.append(B("Ve a la pestaña <b>📄 Reportes PDF</b>."))
    story.append(B("Marca los hallazgos que quieres incluir en el reporte."))
    story.append(B("Elige el idioma (Español o Inglés)."))
    story.append(B("Haz clic en <b>Generar reporte PDF</b>."))
    story.append(B("El PDF se abrirá en una nueva pestaña. Revísalo antes de enviarlo."))
    story.append(B("Envía el reporte a través de la plataforma del programa (HackerOne, Bugcrowd, etc.)."))
    story.append(Spacer(1, 3 * mm))
    story.append(WARN(
        "<b>Antes de enviar:</b> revisa que el PDF no contenga datos personales de terceros, "
        "contraseñas reales, cookies de otras personas ni información que no sea tuya. Tapa o "
        "elimina todo lo que no sea necesario para demostrar el fallo."))

    # ============ 11 ============
    story.append(SECTION(11, "Ejemplos concretos con comandos y qué esperar"))
    story.append(P("Aquí tienes ejemplos reales de comandos y qué resultado confirma que hay fallo."))

    story.append(Paragraph("Ejemplo A — IDOR (acceder a datos de otro usuario)", S_H2))
    story.append(P("Tienes dos cuentas: A (atacante) y B (víctima). Quieres ver el perfil de B usando tu sesión de A."))
    story.append(CODE("curl -s -i 'https://app.objetivo.com/api/users/43' \\"))
    story.append(CODE("  -H 'Authorization: Bearer <TOKEN_DE_A>' \\"))
    story.append(CODE("  -H 'User-Agent: <tu-usuario>-BugBountyAI' | head -n 40"))
    story.append(Spacer(1, 2 * mm))
    story.append(P("<b>Qué esperas encontrar:</b> respuesta <code>200 OK</code> con datos de la Cuenta B (nombre, email, ID que no son tuyos). Si ves eso, es IDOR confirmado."))

    story.append(Paragraph("Ejemplo B — SSRF (el servidor hace una petición por ti)", S_H2))
    story.append(P("El programa acepta una URL en un parámetro (avatar por URL, webhook, etc.). Tú le pones tu dominio de Burp Collaborator."))
    story.append(CODE("curl -s -i -X POST 'https://app.objetivo.com/api/webhook' \\"))
    story.append(CODE("  -H 'Content-Type: application/json' \\"))
    story.append(CODE("  -H 'User-Agent: <tu-usuario>-BugBountyAI' \\"))
    story.append(CODE("  -d '{\"url\":\"http://<TU-ID>.oastify.com\"}' | head -n 40"))
    story.append(P("<b>Qué esperas encontrar:</b> en Burp Collaborator o interactsh aparece una interacción DNS/HTTP cuya IP es del objetivo. Eso confirma SSRF."))

    story.append(Paragraph("Ejemplo C — XSS reflejado", S_H2))
    story.append(P("Un campo de búsqueda refleja lo que escribes sin escaparlo."))
    story.append(CODE("curl -s -G 'https://app.objetivo.com/search' --data-urlencode 'q=<img src=x onerror=alert(document.domain)>' \\"))
    story.append(CODE("  -H 'User-Agent: <tu-usuario>-BugBountyAI' -i | head -n 40"))
    story.append(P("<b>Qué esperas encontrar:</b> en la respuesta aparece <code>&lt;img src=x onerror=alert(document.domain)&gt;</code> SIN escapar (los &lt; siguen siendo &lt;). Eso confirma XSS."))

    story.append(Paragraph("Ejemplo D — Tu caso real (cabeceras Secur0)", S_H2))
    story.append(P(
        "El programa exige cabeceras específicas (ejemplo de Secur0). El comando completo las lleva todas:"))
    story.append(CODE("curl -s -i 'https://heraai.onrender.com/firebase-applet-config.json' \\"))
    story.append(CODE("  -A 'Secur0-<tu-usuario>-BugBountyAI' \\"))
    story.append(CODE("  -H 'X-Secur0-<tu-usuario>: <tu-token>' \\"))
    story.append(CODE("  -H 'X-Secur0-Username: <tu-usuario>' | head -n 30"))
    story.append(Spacer(1, 2 * mm))
    story.append(P("<b>Qué esperas encontrar:</b> una respuesta <code>200</code> con JSON de configuración. Si el servidor responde sin error y con datos, el endpoint está accesible con esas cabeceras."))

    # ============ 12 ============
    story.append(SECTION(12, "Glosario rápido y reglas de oro"))
    story.append(table(
        ["Término", "Qué significa"],
        [
            ["Scope / Alcance", "Los dominios y URLs que el programa te permite probar."],
            ["In-scope", "Dentro del alcance: sí puedes probarlo."],
            ["Out-of-scope", "Fuera del alcance: no lo toques."],
            ["IDOR", "Acceder a datos de otro usuario cambiando un ID en la URL."],
            ["SSRF", "Hacer que el servidor del objetivo pida una URL que tú controlas."],
            ["XSS", "Ejecutar JavaScript en el navegador de la víctima a través del sitio vulnerable."],
            ["JWT", "Token de sesión firmado. Si se manipula, puede dar acceso ajeno."],
            ["P1–P5", "Prioridad del hallazgo: P1 crítico, P5 informativo."],
            ["VDP", "Programa sin recompensa económica (solo reputación)."],
            ["Burp Suite", "Herramienta para interceptar y modificar peticiones web."],
            ["Collaborator", "Servicio de Burp para detectar peticiones hechas por el servidor objetivo."],
        ],
        widths=[45 * mm, 135 * mm],
    ))
    story.append(Spacer(1, 5 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=6))
    story.append(Paragraph("Reglas de oro (léelas antes de empezar)", S_H2))
    story.append(B("<b>1. Solo programas autorizados.</b> Nunca ataques sistemas sin permiso escrito."))
    story.append(B("<b>2. Respeta el scope.</b> Si no está en tu lista de in-scope, no lo toques."))
    story.append(B("<b>3. Dos cuentas propias.</b> Nunca uses cuentas de terceros reales para demostrar un fallo."))
    story.append(B("<b>4. PoC inocuo.</b> Demuestra el fallo con el mínimo impacto posible (no borres datos, no robes contraseñas, no dejes webshells)."))
    story.append(B("<b>5. Tapa datos de terceros.</b> En capturas y reportes, elimina nombres, emails, IPs y cualquier dato ajeno."))
    story.append(B("<b>6. Los pagos son orientativos.</b> No prometas ni esperes una cantidad exacta; el triage decide."))

    story.append(Spacer(1, 10 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        "¡Listo! Ya sabes instalar, configurar, escanear, reproducir, evaluar y reportar con "
        "BugBounty AI. Empieza con un programa pequeño y ve ganando confianza paso a paso.",
        st("final", fontSize=10, leading=14, textColor=NAVY, alignment=TA_CENTER)))

    doc.build(story, canvasmaker=DocCanvas)
    print(f"Guía generada: {OUTPUT}")


if __name__ == "__main__":
    build()
