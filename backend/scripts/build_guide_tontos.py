#!/usr/bin/env python3
"""Genera docs/Guia-Profesional-Para-Tontos.pdf

Guía de BugBounty AI para principiantes absolutos:
- Qué es y para qué sirve
- Instalar y configurar Kali Linux (Burp Suite + dos cuentas)
- Capturas de pantalla reales del programa
- Ejemplos claros con comandos y qué esperar
- Todo lo necesario, escueto y visual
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
    HRFlowable, Image as RLImage, KeepTogether, PageBreak, Paragraph,
    SimpleDocTemplate, Spacer, Table, TableStyle, XPreformatted,
)

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "docs" / "guia-assets" / "capturas-tontos"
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
MARGIN = 14 * mm
CONTENT_W = WIDTH - 2 * MARGIN

# --------------------------------------------------------------------------- fonts
_fonts = []
for n in ["DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf",
          "DejaVuSans-BoldOblique.ttf", "DejaVuSansMono.ttf", "DejaVuSansMono-Bold.ttf"]:
    p = Path("/usr/share/fonts/truetype/dejavu") / n
    _fonts.append(str(p) if p.exists() else None)

if all(_fonts):
    pdfmetrics.registerFont(TTFont("DVS", _fonts[0]))
    pdfmetrics.registerFont(TTFont("DVS-B", _fonts[1]))
    pdfmetrics.registerFont(TTFont("DVS-I", _fonts[2]))
    pdfmetrics.registerFont(TTFont("DVS-BI", _fonts[3]))
    pdfmetrics.registerFont(TTFont("DVS-M", _fonts[4]))
    pdfmetrics.registerFont(TTFont("DVS-MB", _fonts[5]))
    pdfmetrics.registerFontFamily("DVS", normal="DVS", bold="DVS-B",
                                  italic="DVS-I", boldItalic="DVS-BI")
    FAMILY, MONO, MONOB = "DVS", "DVS-M", "DVS-MB"
else:
    FAMILY, MONO, MONOB = "Helvetica", "Courier", "Courier-Bold"

# --------------------------------------------------------------------------- styles
def st(name, **kw):
    base = dict(fontName=FAMILY, fontSize=10, leading=14, textColor=SLATE,
                spaceAfter=6, alignment=TA_LEFT)
    base.update(kw)
    return ParagraphStyle(name, **base)

S_TITLE = st("title", fontName="DVS-B", fontSize=24, leading=29, textColor=NAVY, spaceAfter=4)
S_SUB = st("sub", fontSize=13, leading=17, textColor=MUTED, spaceAfter=10)
S_H1 = st("h1", fontName="DVS-B", fontSize=15, leading=19, textColor=NAVY,
          spaceBefore=14, spaceAfter=6, keepWithNext=1)
S_H2 = st("h2", fontName="DVS-B", fontSize=11.5, leading=15, textColor=TEAL,
          spaceBefore=10, spaceAfter=4, keepWithNext=1)
S_BODY = st("body", spaceAfter=6)
S_BULLET = st("bullet", leftIndent=12, bulletIndent=2, spaceAfter=3)
S_CODE = st("code", fontName=MONO, fontSize=8.5, leading=11, textColor=NAVY,
            backColor=LIGHT, borderColor=BORDER, borderWidth=0.5, borderPadding=6,
            spaceBefore=4, spaceAfter=6)
S_TIP = st("tip", fontSize=9, leading=12, textColor=TEAL, spaceBefore=2,
           spaceAfter=6, backColor=TEAL_BG, borderColor=TEAL, borderWidth=0.5,
           borderPadding=7, leftIndent=8, rightIndent=8)
S_WARN = st("warn", fontSize=9, leading=12, textColor=RED, spaceBefore=2,
            spaceAfter=6, backColor=RED_BG, borderColor=RED, borderWidth=0.5,
            borderPadding=7, leftIndent=8, rightIndent=8)
S_OK = st("ok", fontSize=9, leading=12, textColor=GREEN, spaceBefore=2,
          spaceAfter=6, backColor=colors.HexColor("#f0fdf4"),
          borderColor=GREEN, borderWidth=0.5, borderPadding=7, leftIndent=8, rightIndent=8)
S_TABLE_H = st("tableh", fontName="DVS-B", fontSize=8.5, leading=10, textColor=colors.white)
S_TABLE_C = st("tablec", fontSize=8.5, leading=10, textColor=SLATE)
S_STEP = st("step", fontName="DVS-B", fontSize=11, leading=14, textColor=TEAL,
            spaceBefore=10, spaceAfter=4, keepWithNext=1)

# --------------------------------------------------------------------------- helpers
def P(text, style=S_BODY):
    return Paragraph(text, style)

def B(text, style=S_BULLET):
    return Paragraph(f"<bullet>▪</bullet>{text}", style)

def CODE(text):
    return XPreformatted(escape(text), S_CODE)

def TIP(text):
    return Paragraph(text, S_TIP)

def WARN(text):
    return Paragraph(text, S_WARN)

def OK(text):
    return Paragraph(text, S_OK)

def SECTION(num, title):
    return KeepTogether([
        Paragraph(f"PASO {num}", S_H1),
        Paragraph(title, st("subh", fontName="DVS-B", fontSize=13, leading=17,
                            textColor=TEAL, spaceAfter=7)),
        HRFlowable(width="100%", thickness=1.5, color=TEAL, spaceAfter=8),
    ])

def table(header, rows, widths=None, fs=8.5):
    data = [[Paragraph(h, S_TABLE_H) for h in header]]
    for r in rows:
        data.append([Paragraph(c, S_TABLE_C) for c in r])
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

def img(path, max_w=CONTENT_W, max_h=95 * mm):
    im = PILImage.open(path)
    w, h = im.size
    ratio = min(max_w / w, max_h / h)
    return RLImage(path, width=w * ratio, height=h * ratio)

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
        self.setFillColor(NAVY)
        self.rect(0, HEIGHT - 10 * mm, WIDTH, 10 * mm, stroke=0, fill=1)
        self.setFillColor(colors.white)
        self.setFont("DVS-B", 8.5)
        self.drawString(14 * mm, HEIGHT - 6.5 * mm, "BugBounty AI — Guía para principiantes")
        self.setFont("DVS", 7.5)
        self.drawRightString(WIDTH - 14 * mm, HEIGHT - 6.5 * mm,
                             "Solo para programas autorizados")
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.5)
        self.line(14 * mm, 14 * mm, WIDTH - 14 * mm, 14 * mm)
        self.setFillColor(MUTED)
        self.setFont("DVS", 7.5)
        self.drawString(14 * mm, 10 * mm, "BugBounty AI · Guía paso a paso")
        self.drawRightString(WIDTH - 14 * mm, 10 * mm, f"Página {self._pageNumber} de {total}")

# --------------------------------------------------------------------------- build
def build():
    doc = SimpleDocTemplate(str(OUTPUT), pagesize=A4,
                            leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title="BugBounty AI — Guía para principiantes",
                            author="BugBounty AI")
    story = []

    # ============ PORTADA ============
    story.append(Spacer(1, 18 * mm))
    story.append(Paragraph("🛡️ BugBounty AI", S_TITLE))
    story.append(Paragraph("Guía de uso para principiantes absolutos", S_SUB))
    story.append(HRFlowable(width="55%", thickness=2.5, color=TEAL, spaceAfter=14))
    story.append(P(
        "Esta guía te lleva de la mano, paso a paso, desde que instalas el programa hasta que "
        "generas tu primer reporte PDF. <b>No necesitas ser experto:</b> solo saber copiar y pegar, "
        "y tener permiso para probar el programa que elijas."))
    story.append(Spacer(1, 6 * mm))
    story.append(WARN(
        "<b>Regla de oro:</b> solo úsalo en programas de bug bounty con autorización escrita "
        "(HackerOne, Bugcrowd, Intigriti, YesWeHack, VDP…) o en sistemas que <b>tú posees</b>. "
        "Nunca ataques sistemas ajenos sin permiso. El programa bloquea comandos que salen del "
        "alcance, pero tú eres responsable de respetarlo."))
    story.append(PageBreak())

    # ============ ÍNDICE ============
    story.append(Paragraph("Contenido", S_H1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    toc = [
        ("1", "Qué es BugBounty AI y para qué sirve"),
        ("2", "Instalar y configurar Kali Linux"),
        ("3", "Crear dos cuentas de navegador (atacante y víctima)"),
        ("4", "Configurar Burp Suite con las dos cuentas"),
        ("5", "Instalar y levantar BugBounty AI"),
        ("6", "Capturas reales del programa"),
        ("7", "Crear tu primer proyecto y definir el alcance"),
        ("8", "Lanzar un escaneo automático (solo in-scope)"),
        ("9", "Crear un hallazgo y reproducirlo paso a paso"),
        ("10", "¿Merece la pena enviarlo? (P1-P5 y pago orientativo)"),
        ("11", "Generar el reporte PDF y enviarlo al programa"),
        ("12", "Ejemplos concretos con comandos y qué esperar"),
        ("13", "¿De dónde saco cada valor? (guía paso a paso para tontos)"),
        ("14", "Instalar y arrancar el MCP de Burp Suite"),
        ("15", "Galería de payloads integrada"),
        ("16", "Reglas de oro y glosario rápido"),
    ]
    for num, t in toc:
        story.append(Paragraph(f"<b>{num}.</b>&nbsp;&nbsp;{t}", S_BULLET))
    story.append(PageBreak())

    # ============ 1 ============
    story.append(SECTION(1, "Qué es BugBounty AI y para qué sirve"))
    story.append(P(
        "BugBounty AI te ayuda a buscar, reproducir y reportar vulnerabilidades en programas de "
        "<b>bug bounty</b> (recompensas por encontrar fallos de seguridad). Es como un cuaderno "
        "inteligente que te dice qué probar, cómo probarlo, si merece la pena reportarlo y cuánto "
        "podrían pagarte."))
    story.append(B("<b>Busca</b> vulnerabilidades solo dentro del alcance autorizado (scope)."))
    story.append(B("<b>Reproduce</b> cada fallo con guías paso a paso y Burp Suite."))
    story.append(B("<b>Evalúa</b> si merece enviarse y cuánto podrían pagarte (P1 a P5)."))
    story.append(B("<b>Reporta</b> con un PDF listo para enviar al programa."))
    story.append(Spacer(1, 3 * mm))
    story.append(WARN("<b>La herramienta no hackea por ti sola.</b> Tú ejecutas los comandos y tú "
                      "asumes la responsabilidad legal."))

    # ============ 2 ============
    story.append(SECTION(2, "Instalar y configurar Kali Linux"))
    story.append(P("Kali Linux ya trae muchas herramientas. Solo faltan unas cuantas:"))
    story.append(B("<b>Burp Suite Community</b> (gratis): para interceptar peticiones web."))
    story.append(B("<b>Dos navegadores</b> (Firefox o Chromium): uno para la cuenta A y otro para la B."))
    story.append(B("<b>Node.js y npm</b>: para el frontend de BugBounty AI."))
    story.append(Spacer(1, 2 * mm))
    story.append(CODE("# Instalar Burp Suite (si no está ya)"))
    story.append(CODE("sudo apt update && sudo apt install burpsuite"))
    story.append(Spacer(1, 2 * mm))
    story.append(CODE("# Instalar Node.js (si no lo tienes)"))
    story.append(CODE("sudo apt install nodejs npm"))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP(
        "<b>Para tontos:</b> si usas Kali, abre una terminal (icono negro >_ en la barra de "
        "tareas) y pega los comandos uno por uno."))

    # ============ 3 ============
    story.append(SECTION(3, "Crear dos cuentas de navegador (atacante y víctima)"))
    story.append(P(
        "Muchas vulnerabilidades (IDOR, BFLA, etc.) necesitan <b>dos cuentas propias</b>: una que "
        "ataca (A) y otra que es la víctima (B). No uses cuentas de gente real."))
    story.append(B("Abre dos <b>perfiles de navegador independientes</b>."))
    story.append(B("En Chromium/Firefox: menú > Perfiles > Añadir perfil. Crea «Cuenta A» y «Cuenta B»."))
    story.append(B("Registra cada perfil con un correo distinto (puedes usar alias tipo "
                   "<code>tuusuario+cuentaA@tudominio.com</code>)."))
    story.append(B("Inicia sesión en cada perfil con su propia cuenta y no las mezcles."))
    story.append(B("Anota en un cuaderno: email, usuario, ID, cookie/token de cada cuenta."))
    story.append(Spacer(1, 2 * mm))
    story.append(OK("<b>Cuenta A</b> = atacante · <b>Cuenta B</b> = víctima. Nunca cierres ninguna sesión mientras pruebas."))

    # ============ 4 ============
    story.append(SECTION(4, "Configurar Burp Suite con las dos cuentas"))
    story.append(P("Burp se pone en medio entre tu navegador y la web para ver y modificar peticiones."))
    story.append(B("1. Abre Burp Suite Community y crea un proyecto temporal."))
    story.append(B("2. Ve a <b>Proxy > Proxy settings</b> y confirma que el listener está en "
                   "<code>127.0.0.1:8080</code>."))
    story.append(B("3. En cada perfil de navegador, configura el proxy HTTP/HTTPS en "
                   "<code>127.0.0.1:8080</code> (usa FoxyProxy o la configuración del navegador)."))
    story.append(B("4. Instala el certificado CA de Burp: con el proxy activo, visita "
                   "<code>http://burp</code>, descarga el certificado e impórtalo como autoridad "
                   "de confianza en cada perfil."))
    story.append(B("5. En Burp, deja «Proxy > Intercept» en <b>«Intercept is off»</b> y navega "
                   "normalmente; las peticiones aparecerán en <b>Proxy > HTTP history</b>."))
    story.append(B("6. Para enviar una petición a Repeater: clic derecho > «Send to Repeater» "
                   "(Ctrl+R), cambia un parámetro, pulsa «Send» (Ctrl+Enter) y compara respuestas."))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph("¿Cuándo tengo que activar el proxy de Burp?", S_H2))
    story.append(P("El proxy se activa (FoxyProxy > perfil «Burp» en ON, o Configuración > Red > "
                   "Proxy manual 127.0.0.1:8080) SIEMPRE que quieras que Burp vea tus peticiones. "
                   "En concreto, actívalo en estos momentos:"))
    story.append(B("<b>Antes de navegar por la web del objetivo</b> para capturar la petición en "
                   "<b>Proxy > HTTP history</b> (p. ej. para copiarla a Repeater). Sin proxy activo, "
                   "la petición no aparece en Burp."))
    story.append(B("<b>Antes de iniciar sesión con la Cuenta A o B</b> si quieres ver/copiar el token "
                   "o la cookie de sesión desde HTTP history."))
    story.append(B("<b>Antes de subir un fichero, enviar un formulario o editar tu perfil</b> para "
                   "interceptar esa petición concreta."))
    story.append(B("<b>En cualquier paso de la guía que lleve el aviso «🌐 PROXY DE BURP: activa el "
                   "proxy…»</b>. La guía te lo dice en los pasos que lo necesitan."))
    story.append(B("<b>No hace falta</b> tenerlo activo para lanzar comandos <code>curl</code> desde "
                   "terminal ni para usar Repeater una vez copiada la petición (Repeater envía directo). "
                   "Si navegas y no ves tráfico en HTTP history, revisa que el proxy esté en ON."))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP("Siempre prueba con tus dos cuentas propias. Nunca uses datos reales de otros usuarios."))

    # ============ 5 ============
    story.append(SECTION(5, "Instalar y levantar BugBounty AI"))
    story.append(P("Abre dos terminales."))
    story.append(B("<b>Terminal A — Backend:</b>"))
    story.append(CODE("cd bugbounty-ai/backend"))
    story.append(CODE("source .venv/bin/activate"))
    story.append(CODE("uvicorn app.main:app --host 127.0.0.1 --port 8000"))
    story.append(B("<b>Terminal B — Frontend:</b>"))
    story.append(CODE("cd bugbounty-ai/frontend"))
    story.append(CODE("PATH=/tmp/opencode/node/bin:$PATH npm run dev"))
    story.append(Spacer(1, 3 * mm))
    story.append(P(
        "Abre tu navegador en <b>http://localhost:5173</b>. Deberías ver la lista de proyectos. "
        "El backend responde en <b>http://127.0.0.1:8000</b>."))
    story.append(OK("<b>Éxito:</b> ves la pantalla de proyectos y el backend dice <code>{ok:true}</code>."))

    # ============ 6 ============
    story.append(SECTION(6, "Capturas reales del programa"))
    story.append(P("A continuación ves las dos pantallas principales de BugBounty AI."))
    story.append(P("Pantalla 1 — Lista de proyectos (dashboard):", S_H2))
    story.append(img(str(ASSETS / "01-dashboard.png"), max_w=CONTENT_W * 0.95, max_h=80 * mm))
    story.append(Spacer(1, 4 * mm))
    story.append(P("Pantalla 2 — Detalle de un proyecto con sus pestañas:", S_H2))
    story.append(img(str(ASSETS / "02-proyecto.png"), max_w=CONTENT_W * 0.95, max_h=80 * mm))
    story.append(Spacer(1, 4 * mm))
    story.append(B("<b>🎯 Scope:</b> defines qué dominios probar y cuáles excluir."))
    story.append(B("<b>🤖 Escaneos IA:</b> lanzas reconocimiento automático solo dentro del scope."))
    story.append(B("<b>🧭 Metodología:</b> checklists WSTG e hipótesis de ataque manual."))
    story.append(B("<b>🐞 Vulnerabilidades:</b> creas hallazgos, generas guías y ves cuánto pagarían."))
    story.append(B("<b>📄 Reportes PDF:</b> generas el reporte final para enviar al programa."))

    # ============ 7 ============
    story.append(SECTION(7, "Crear tu primer proyecto y definir el alcance"))
    story.append(P(
        "Un proyecto representa un programa de bug bounty. Lo primero es decirle qué está permitido "
        "probar y qué no."))
    story.append(B("Haz clic en <b>+ Nuevo proyecto</b>."))
    story.append(B("Rellena nombre, plataforma (HackerOne, Bugcrowd…) y URL del programa."))
    story.append(B("En <b>Scope (dentro del alcance)</b>, añade los dominios que SÍ puedes probar. "
                   "Ejemplo: <code>*.ejemplo.com</code> o <code>https://api.ejemplo.com/v1</code>."))
    story.append(B("En <b>Fuera de alcance</b>, añade lo que NO debes tocar. Ejemplo: "
                   "<code>admin.ejemplo.com</code>."))
    story.append(B("En <b>Reglas del programa</b>, pega lo que diga sobre vulnerabilidades aceptadas."))
    story.append(B("Haz clic en <b>Guardar scope y reglas</b>."))
    story.append(Spacer(1, 3 * mm))
    story.append(WARN("<b>Nunca pongas un dominio que no sea tuyo ni del programa autorizado.</b>"))

    # ============ 8 ============
    story.append(SECTION(8, "Lanzar un escaneo automático (solo in-scope)"))
    story.append(P(
        "El escaneo busca subdominios, puertos abiertos y posibles vulnerabilidades solo sobre lo "
        "que definiste en el scope."))
    story.append(B("Ve a <b>🤖 Escaneos IA</b> de tu proyecto."))
    story.append(B("Elige las fases (por defecto: recon, discovery, js, scan)."))
    story.append(B("Escribe un objetivo, por ejemplo: <i>Buscar fallos en la API de usuarios</i>."))
    story.append(B("Haz clic en <b>Lanzar escaneo</b> y espera a que termine."))
    story.append(B("Revisa los pasos ejecutados y sus salidas en la consola del escaneo."))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP("<b>El escaneo nunca sale del scope.</b> Si intentas escanear algo ajeno, se bloquea."))

    # ============ 9 ============
    story.append(SECTION(9, "Crear un hallazgo y reproducirlo paso a paso"))
    story.append(P(
        "Cuando creas que encontraste algo, créalo como hallazgo para documentarlo y generar su "
        "guía de reproducción."))
    story.append(B("Ve a <b>🐞 Vulnerabilidades</b> y haz clic en <b>＋ Añadir manual</b>."))
    story.append(B("Rellena título, severidad, activo (URL dentro del scope), tipo y descripción."))
    story.append(B("En <b>Pasos para recrearla</b>, añade cada paso: qué haces, el comando exacto y qué captura tomar."))
    story.append(B("En <b>Evidencia</b>, pega salidas de terminal o capturas relevantes."))
    story.append(B("Haz clic en <b>🧠 Generar guía paso a paso</b> para que la IA redacte la guía con Burp y las dos cuentas."))
    story.append(Spacer(1, 3 * mm))
    story.append(P("<b>Analizar la salida de un comando:</b>", S_H2))
    story.append(P(
        "En cada paso de reproducción hay un cuadro para pegar la salida de la terminal o de Burp. "
        "Pégala y pulsa <b>Analizar salida</b>. El programa te dirá si confirma o descarta el fallo, "
        "por qué, y qué hacer a continuación."))

    # ============ 10 ============
    story.append(SECTION(10, "¿Merece la pena enviarlo? (P1-P5 y pago orientativo)"))
    story.append(P(
        "Antes de escribir el reporte, el programa evalúa cada hallazgo y muestra una tarjeta "
        "<b>💰 ¿Merece la pena enviarlo?</b> con:"))
    story.append(B("<b>Recomendación:</b> ✅ Sí, envíalo / 🤔 Revísalo antes / 🚫 No lo envíes."))
    story.append(B("<b>Prioridad P1–P5:</b> P1 crítico, P2 alto, P3 medio, P4 bajo, P5 informativo."))
    story.append(B("<b>Pago orientativo:</b> rango aproximado en USD según la plataforma y prioridad."))
    story.append(B("<b>Alcance:</b> si el activo está dentro o fuera del scope autorizado."))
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
        widths=[22 * mm, 105 * mm, 53 * mm],
    ))
    story.append(Spacer(1, 3 * mm))
    story.append(TIP(
        "<b>Los pagos son solo orientativos.</b> El pago real depende del programa, del impacto "
        "demostrado y del triage. Un duplicado o un informativo no se suelen pagar."))

    # ============ 11 ============
    story.append(SECTION(11, "Generar el reporte PDF y enviarlo al programa"))
    story.append(P(
        "Cuando tengas hallazgos verificados, genera el reporte final para enviarlo."))
    story.append(B("Ve a <b>📄 Reportes PDF</b>."))
    story.append(B("Marca los hallazgos que quieres incluir."))
    story.append(B("Elige el idioma (Español o Inglés)."))
    story.append(B("Haz clic en <b>Generar reporte PDF</b>."))
    story.append(B("El PDF se abre en una pestaña nueva. Revísalo antes de enviarlo."))
    story.append(B("Envía el reporte por la plataforma del programa (HackerOne, Bugcrowd…)."))
    story.append(Spacer(1, 3 * mm))
    story.append(WARN(
        "<b>Antes de enviar:</b> revisa que el PDF no contenga datos personales de terceros, "
        "contraseñas reales ni cookies de otras personas. Tapa o elimina todo lo innecesario."))

    # ============ 12 ============
    story.append(SECTION(12, "Ejemplos concretos con comandos y qué esperar"))
    story.append(P("Comandos listos para copiar y pegar. Sustituye lo que va entre < > por tus datos."))

    story.append(Paragraph("Ejemplo A — IDOR (leer datos de otro usuario)", S_H2))
    story.append(P("Tienes cuenta A (atacante) y cuenta B (víctima). Quieres ver el perfil de B con tu sesión de A."))
    story.append(CODE("curl -s -i 'https://app.objetivo.com/api/users/43' \\"))
    story.append(CODE("  -H 'Authorization: Bearer <TOKEN_DE_A>' \\"))
    story.append(CODE("  -H 'User-Agent: <tu-usuario>-BugBountyAI' | head -n 40"))
    story.append(P("<b>Qué esperas encontrar:</b> respuesta <code>200 OK</code> con datos de la Cuenta B "
                   "(nombre, email, ID que no son tuyos). Si ves eso, es IDOR confirmado."))

    story.append(Paragraph("Ejemplo B — SSRF (el servidor hace una petición por ti)", S_H2))
    story.append(P("El programa acepta una URL en un parámetro. Tú le pones tu dominio de Burp Collaborator."))
    story.append(CODE("curl -s -i -X POST 'https://app.objetivo.com/api/webhook' \\"))
    story.append(CODE("  -H 'Content-Type: application/json' \\"))
    story.append(CODE("  -H 'User-Agent: <tu-usuario>-BugBountyAI' \\"))
    story.append(CODE("  -d '{\"url\":\"http://<TU-ID>.oastify.com\"}' | head -n 40"))
    story.append(P("<b>Qué esperas encontrar:</b> en Burp Collaborator aparece una interacción cuya IP es del objetivo. Eso confirma SSRF."))

    story.append(Paragraph("Ejemplo C — XSS reflejado", S_H2))
    story.append(P("Un campo de búsqueda refleja lo que escribes sin escaparlo."))
    story.append(CODE("curl -s -G 'https://app.objetivo.com/search' --data-urlencode 'q=<img src=x onerror=alert(document.domain)>' \\"))
    story.append(CODE("  -H 'User-Agent: <tu-usuario>-BugBountyAI' -i | head -n 40"))
    story.append(P("<b>Qué esperas encontrar:</b> en la respuesta aparece el payload SIN escapar "
                   "(los <code>&lt;</code> siguen siendo <code>&lt;</code>). Eso confirma XSS."))

    story.append(Paragraph("Ejemplo D — Cabeceras Secur0 (caso real)", S_H2))
    story.append(P("El programa exige cabeceras específicas. El comando completo las lleva todas:"))
    story.append(CODE("curl -s -i 'https://heraai.onrender.com/firebase-applet-config.json' \\"))
    story.append(CODE("  -A 'Secur0-<tu-usuario>-BugBountyAI' \\"))
    story.append(CODE("  -H 'X-Secur0-<tu-usuario>: <tu-token>' \\"))
    story.append(CODE("  -H 'X-Secur0-Username: <tu-usuario>' | head -n 30"))
    story.append(P("<b>Qué esperas encontrar:</b> respuesta <code>200</code> con JSON de configuración. "
                   "Si responde sin error, el endpoint está accesible con esas cabeceras."))

    # ============ 13 ============
    story.append(SECTION(13, "¿De dónde saco cada valor? (guía paso a paso para tontos)"))
    story.append(P(
        "En los comandos verás valores entre < > que debes sustituir por los tuyos. Aquí te digo "
        "exactamente dónde encontrar cada uno, paso a paso, como si fueras un principiante absoluto."))

    story.append(Paragraph("<b>1) <token-de-a> (token de tu Cuenta A / atacante)</b>", S_H2))
    story.append(P(
        "Es el token o cookie de sesión de tu cuenta de prueba A (la que ataca). Lo sacas así:"))
    story.append(B("1. Abre Chromium o Firefox con el <b>perfil de la Cuenta A</b> y el proxy de Burp activo."))
    story.append(B("2. Inicia sesión en la web del programa con tu Cuenta A."))
    story.append(B("3. Abre las Herramientas de Desarrollador (F12) y ve a la pestaña <b>Network</b> (Red)."))
    story.append(B("4. Haz cualquier petición en la web (por ejemplo, recarga la página o abre tu perfil)."))
    story.append(B("5. Clic en esa petición y busca la cabecera <b>Authorization</b> o la cookie <b>Cookie</b>."))
    story.append(B("6. Copia el valor completo (ej. <code>Bearer abc123def456</code> o <code>session=xyz789</code>)."))
    story.append(B("7. En el comando, reemplaza <code><TOKEN_DE_A></code> por ese valor, incluyendo la palabra <code>Bearer</code> si va delante."))
    story.append(CODE("curl -s -i 'https://app.objetivo.com/api/users/43' \\"))
    story.append(CODE("  -H 'Authorization: Bearer abc123def456' \\"))
    story.append(CODE("  -H 'User-Agent: juan-BugBountyAI' | head -n 40"))

    story.append(Paragraph("<b>2) <token-de-b> (token de la Cuenta B / víctima)</b>", S_H2))
    story.append(P(
        "Es el token de la cuenta B, la que es la \"víctima\" en tu prueba. Lo sacas exactamente igual que "
        "el de A, pero desde el <b>perfil de la Cuenta B</b> (navegador distinto o perfil distinto)."))
    story.append(B("1. Abre el perfil de la Cuenta B en el navegador."))
    story.append(B("2. Inicia sesión con tu cuenta B."))
    story.append(B("3. F12 > Network > busca la cabecera Authorization o Cookie > copia el valor."))
    story.append(B("4. Úsalo cuando el playbook te pida <TOKEN_DE_B>."))

    story.append(Paragraph("<b>3) <tu-usuario> (tu apodo en el programa)</b>", S_H2))
    story.append(P(
        "Es tu nombre de usuario o alias en el programa de bug bounty (HackerOne, Bugcrowd, etc.). "
        "Se usa en la cabecera User-Agent para que el programa sepa quién eres y no te confunda con "
        "un atacante real."))
    story.append(B("1. Entra en tu perfil del programa (HackerOne, Bugcrowd…)."))
    story.append(B("2. Copia tu nombre de usuario. Ejemplo: si tu perfil es hackerone.com/users/juanperez, tu usuario es <code>juanperez</code>."))
    story.append(B("3. En el comando, reemplaza <code><tu-usuario></code> por <code>juanperez</code>."))
    story.append(CODE("  -A 'Secur0-juanperez-BugBountyAI' \\"))
    story.append(CODE("  -H 'X-Secur0-Username: juanperez' | head -n 30"))

    story.append(Paragraph("<b>4) <tu-token> (token de API del programa, si lo pide)</b>", S_H2))
    story.append(P(
        "Algunos programas (como Secur0) exigen un token personal en una cabecera. Lo sacas de la "
        "página de tu perfil o de los ajustes de la cuenta en la plataforma del programa."))
    story.append(B("1. Ve a los ajustes de tu cuenta en el programa."))
    story.append(B("2. Busca «API token», «Personal token» o «Access token»."))
    story.append(B("3. Copia el valor y pégalo donde diga <code><tu-token></code>."))
    story.append(WARN("<b>Nunca compartas este token con nadie.</b> Es como tu contraseña."))

    story.append(Paragraph("<b>5) <tu-id>.oastify.com (tu dominio de Burp Collaborator)</b>", S_H2))
    story.append(P(
        "Es un subdominio único que tú controlas para detectar si el servidor del objetivo hace "
        "peticiones hacia afuera (SSRF). Lo sacas de Burp Suite."))
    story.append(B("1. Abre Burp Suite Community."))
    story.append(B("2. Ve a la pestaña <b>Collaborator</b> (arriba, junto a Target, Proxy…)."))
    story.append(B("3. Haz clic en «Copy to clipboard» para copiar un subdominio único "
                   "(ej. <code>a1b2c3d4.oastify.com</code>)."))
    story.append(B("4. En el comando, reemplaza <code><TU-ID></code> por esa parte: <code>a1b2c3d4</code>."))
    story.append(CODE("  -d '{\"url\":\"http://a1b2c3d4.oastify.com\"}' | head -n 40"))
    story.append(B("5. Luego, en Burp Collaborator, pulsa «Poll now» para ver si el servidor del objetivo te visitó."))

    story.append(Paragraph("<b>6) <id-de-mi-objeto> y <id-de-b> (IDs de tus objetos de prueba)</b>", S_H2))
    story.append(P(
        "Para IDOR necesitas dos IDs: uno de tu objeto (Cuenta A) y otro del objeto de B. Los sacas así:"))
    story.append(B("1. Con la cuenta A, abre un objeto tuyo (un perfil, un pedido, un mensaje…)."))
    story.append(B("2. En la URL verás un número: ese es <b>tu ID</b> (ej. 42). Anótalo."))
    story.append(B("3. Con la cuenta B, abre un objeto equivalente suyo. Anota su ID (ej. 43)."))
    story.append(B("4. En el comando, usa tu ID (42) para la petición propia y el de B (43) para probar el IDOR."))
    story.append(CODE("curl -s -i 'https://app.objetivo.com/api/users/43' \\"))
    story.append(CODE("  -H 'Authorization: Bearer <TOKEN_DE_A>'"))

    story.append(Paragraph("<b>7) <archivo-request.txt> (petición guardada de Burp)</b>", S_H2))
    story.append(P(
        "Para sqlmap necesitas guardar la petición vulnerable desde Burp en un archivo."))
    story.append(B("1. En Burp > HTTP history, clic derecho sobre la petición vulnerable."))
    story.append(B("2. Elige «Copy to file» o «Save item» y guárdalo como <code>request.txt</code>."))
    story.append(B("3. Lanza sqlmap: <code>sqlmap -r request.txt -p id --batch --banner</code>."))

    story.append(Spacer(1, 4 * mm))
    story.append(OK(
        "<b>Resumen rápido:</b> <token-de-a> y <token-de-b> los sacas de F12 > Network en cada "
        "perfil de navegador. <tu-usuario> es tu nombre de perfil en HackerOne/Bugcrowd. "
        "<tu-token> lo saca del perfil de la plataforma. <tu-id>.oastify.com lo sacas de Burp > "
        "Collaborator. Los IDs los sacas de las URLs de tus objetos de prueba. Y request.txt lo "
        "guardas con clic derecho > Copy to file en Burp."))

    # ============ 14 ============
    story.append(SECTION(14, "Instalar y arrancar el MCP de Burp Suite"))
    story.append(P(
        "El <b>MCP de Burp Suite</b> es una extensión oficial de Burp (BApp Store) que expone Burp "
        "a herramientas externas (como BugBounty AI) para leer el historial de peticiones. Es "
        "<b>opcional</b>: la app funciona sin él, pero si lo activas puedes consultar si está "
        "disponible y traer el historial de Burp desde la API."))
    story.append(Paragraph("Instalar la extensión en Burp", S_H2))
    story.append(B("1. Abre <b>Burp Suite</b> (Community o Pro) con tu proyecto habitual."))
    story.append(B("2. Ve a la pestaña <b>Extensions > BApp Store</b>."))
    story.append(B("3. En la barra de búsqueda escribe <b>MCP Server</b> (extensión de PortSwigger) y pulsa <b>Install</b>."))
    story.append(B("4. Cuando termine, aparecerá una pestaña/panel <b>MCP</b> en Burp. Actívala y "
                   "copia la URL y el puerto que muestra (por ejemplo <code>http://127.0.0.1:1337</code> "
                   "o el puerto que indique la extensión)."))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph("Arrancar / conectar BugBounty AI con el MCP de Burp", S_H2))
    story.append(B("5. Deja Burp abierto con la extensión MCP activa."))
    story.append(B("6. Si la URL/puerto de Burp es distinto de <code>http://127.0.0.1:1337</code>, "
                   "arranca el backend indicando la URL en la variable de entorno:"))
    story.append(CODE("BUGBOUNTY_BURP_MCP_URL=http://127.0.0.1:9876 \\"))
    story.append(CODE("  uvicorn app.main:app --host 127.0.0.1 --port 8000"))
    story.append(B("7. Comprueba desde otra terminal que la app lo detecta:"))
    story.append(CODE("curl http://127.0.0.1:8000/api/burp-mcp/status"))
    story.append(CODE("# Respuesta esperada: {\"available\": true, \"url\": \"http://127.0.0.1:...\"}"))
    story.append(B("8. Para traer el historial de peticiones de Burp:"))
    story.append(CODE("curl -X POST http://127.0.0.1:8000/api/burp-mcp/history"))
    story.append(Spacer(1, 2 * mm))
    story.append(TIP(
        "<b>Si no tienes Burp MCP:</b> no pasa nada. <code>/api/burp-mcp/status</code> devolverá "
        "<code>{\"available\": false}</code> y el resto de la app (guías, verificador, payloads, "
        "reportes) funciona igual. El MCP solo añade la lectura automática del historial de Burp."))

    # ============ 15 ============
    story.append(SECTION(15, "Galería de payloads integrada"))
    story.append(P(
        "En cada proyecto tienes una pestaña <b>🧪 Payloads</b> con una galería de payloads de bug "
        "bounty por tipo de vulnerabilidad, lista para copiar y pegar en Burp Repeater/Intruder o "
        "en <code>curl</code>."))
    story.append(B("Categorías incluidas (19): XSS, SQLi, SSRF, LFI, SSTI, XXE, RCE / Command Injection, "
                   "Open Redirect, CORS, CSRF, JWT, subida de archivos, reset de contraseña / Host "
                   "header, lógica de negocio, deserialización insegura, IDOR/BOLA, BFLA, subdomain "
                   "takeover y race condition."))
    story.append(B("Cada payload muestra: <b>dónde se prueba</b> (parámetro, cabecera, cookie…) y "
                   "<b>qué esperar</b> para saber si confirma el fallo."))
    story.append(B("Puedes filtrar por categoría y buscar por texto; cada tarjeta tiene un botón "
                   "de copiar."))
    story.append(B("En el detalle de cada hallazgo aparece <b>🧪 Payloads sugeridos</b> automáticamente "
                   "según su tipo (IDOR, XSS, SQLi…), sin tener que buscarlos."))
    story.append(B("También por API: <code>GET /api/payloads</code>, "
                   "<code>GET /api/payloads/{categoria}</code> y <code>GET /api/payloads/suggest?text=…</code>."))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph("🔎 Analizar JS: endpoints ocultos y source maps", S_H2))
    story.append(P(
        "En la pestaña de escaneos, el botón <b>🔎 Analizar JS</b> descarga el bundle JavaScript del "
        "objetivo in-scope y extrae endpoints <code>/api/…</code> que el crawl no vio, detecta source "
        "maps (<code>.js.map</code>) expuestos, ficheros de configuración accesibles (firebase-applet-config.json, "
        "robots.txt, swagger.json…) y posibles secretos. Crea hipótesis en Metodología y avisa de los "
        "source maps expuestos."))
    story.append(CODE("curl -X POST http://127.0.0.1:8000/api/scans/<SCAN_ID>/parse-js"))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph("🧑‍💻 Código (OWASP Top 10) y comandos Linux seguros", S_H2))
    story.append(P(
        "Si el scope es un <b>repositorio de código</b> (Otro activo, p. ej. github.com/usuario/repo), "
        "ve a la pestaña <b>🧑‍💻 Código</b> y pulsa <b>Analizar código (OWASP Top 10)</b>: clona el "
        "repo in-scope en local (solo lectura) y busca patrones de A01–A10 (control de acceso, "
        "criptografía, inyección, diseño inseguro, misconfiguración, dependencias antiguas, auth/JWT, "
        "deserialización, logging y SSRF), además de secretos. Crea hallazgos borrador con evidencia "
        "y pasos <code>grep</code>."))
    story.append(P(
        "El botón <b>⚡ Verificar automáticamente</b> de un paso ya no se limita a <code>curl</code>: "
        "también ejecuta comandos Linux de solo lectura como <code>grep</code>, <code>git</code> "
        "(log/show/blame/grep/diff/clone del repo in-scope), <code>sed</code>, <code>cat</code>, "
        "<code>head</code>, <code>tail</code>, <code>find</code>, <code>ls</code>, <code>pwd</code>. "
        "Siempre sin pipes, redirecciones ni shell y validando el scope."))
    story.append(WARN(
        "Los payloads son PoC mínimos e inocuos (alert, id, sleep…). Úsalos solo en programas "
        "autorizados y dentro del scope. Nunca uses payloads destructivos ni exfiltres datos de terceros."))

    # ============ 16 ============
    story.append(SECTION(16, "Reglas de oro y glosario rápido"))
    story.append(table(
        ["Término", "Qué significa"],
        [
            ["Scope / Alcance", "Dominios y URLs que el programa te permite probar."],
            ["In-scope", "Dentro del alcance: sí puedes probarlo."],
            ["Out-of-scope", "Fuera del alcance: no lo toques."],
            ["IDOR", "Acceder a datos de otro usuario cambiando un ID en la URL."],
            ["SSRF", "Hacer que el servidor del objetivo pida una URL que tú controlas."],
            ["XSS", "Ejecutar JavaScript en el navegador de la víctima."],
            ["JWT", "Token de sesión firmado. Si se manipula, puede dar acceso ajeno."],
            ["P1–P5", "Prioridad: P1 crítico, P5 informativo."],
            ["VDP", "Programa sin recompensa económica (solo reputación)."],
            ["Burp Suite", "Herramienta para interceptar y modificar peticiones web."],
            ["Collaborator", "Servicio de Burp para detectar peticiones del servidor objetivo."],
        ],
        widths=[42 * mm, 138 * mm],
    ))
    story.append(Spacer(1, 5 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=6))
    story.append(Paragraph("Reglas de oro", S_H2))
    story.append(B("<b>1. Solo programas autorizados.</b> Nunca ataques sin permiso escrito."))
    story.append(B("<b>2. Respeta el scope.</b> Si no está en tu lista de in-scope, no lo toques."))
    story.append(B("<b>3. Dos cuentas propias.</b> Nunca uses cuentas de terceros reales."))
    story.append(B("<b>4. PoC inocuo.</b> Demuestra el fallo con el mínimo impacto posible."))
    story.append(B("<b>5. Tapa datos de terceros.</b> En capturas y reportes, elimina nombres, emails, IPs."))
    story.append(B("<b>6. Los pagos son orientativos.</b> El triage decide cuánto pagar, no la herramienta."))
    story.append(Spacer(1, 10 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=6))
    story.append(P(
        "¡Listo! Ya sabes instalar, configurar, escanear, reproducir, evaluar y reportar con "
        "BugBounty AI. Empieza con un programa pequeño y ve ganando confianza paso a paso.",
        st("final", fontSize=10, leading=14, textColor=NAVY, alignment=TA_CENTER)))

    doc.build(story, canvasmaker=DocCanvas)
    print(f"Guía generada: {OUTPUT}")


if __name__ == "__main__":
    build()
