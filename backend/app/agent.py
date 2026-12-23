"""AI agent orchestrator: plan -> execute (hybrid) -> analyze -> triage -> findings.

Safety model:
- Only whitelisted tools from the registry can be executed.
- Every network target in every command is validated against project scope.
- command_policy decides the exact arguments right before execution: only options from a
  closed list, plus the program headers, rate limit and redirect limits it always adds.
- Commands run without a shell (argv list), with a hard timeout, and can be stopped.
- Out-of-scope steps are BLOCKED, never executed.
"""
import asyncio
import ipaddress
import difflib
import json
import os
import re
import shlex
import tempfile
import traceback
from pathlib import Path

from . import command_policy, db, llm, methodology, noise, notify, playbooks, resources_data, runner, scope, tools

MAX_STEPS = 16
FOLLOWUP_MAX_STEPS = 8
FOLLOWUP_MAX_HOSTS = 8
MAX_FOLLOWUP_ROUNDS = 2

def _sandbox_config() -> tuple[bool, str]:
    """Devuelve (sandbox activa, modo) según ajustes y BUGBOUNTY_SANDBOX."""
    settings = llm.get_settings()
    sandbox_on = bool(settings.get("sandbox")) or str(
        os.environ.get("BUGBOUNTY_SANDBOX", "")).lower() in ("1", "true", "yes", "on")
    return sandbox_on, settings.get("sandbox_mode") or "auto"


PLAN_SYSTEM = """Eres un experto en bug bounty autorizado (HackerOne, Bugcrowd, Intigriti).
Diseñas planes de reconocimiento y búsqueda de vulnerabilidades ESTRICTAMENTE dentro del scope dado.
Reglas:
- Solo puedes usar herramientas de la lista proporcionada.
- Cada comando debe atacar EXCLUSIVAMENTE objetivos in-scope; jamás los excluidos.
- Comandos no interactivos, sin shell pipes, sin redirecciones, sin sudo.
- Usa SOLO las opciones de la lista «OPCIONES PERMITIDAS». Con cualquier otra, el paso no se ejecuta.
- No añadas opciones de velocidad, redirecciones, proxy ni ficheros de salida: las controla la app.
- Escribe siempre la URL completa del objetivo (https://...), con la ruta si el scope la limita.
- Si se adjuntan REQUISITOS DE PARTICIPACIÓN de la plataforma (User-Agent, cabeceras, alias de
  email, handle), la app añade sola el User-Agent y las cabeceras configuradas. Añade con -H solo
  las que exijan las reglas del programa y no estén en esa lista.
- Si se adjunta una BASE DE CONOCIMIENTO, úsala para elegir la técnica y la herramienta más
  rentables en cada fase; pero el campo "tool" de cada paso DEBE ser una de la lista permitida
  (las demás herramientas solo valen como referencia para pasos manuales).
- Si el scope es una URL concreta (p. ej. https://host/ o una ruta), NO propongas nmap ni escaneo
  de puertos: solo está autorizado ese esquema/puerto. Para descubrir directorios usa ffuf/gobuster
  con diccionarios pequeños y respetando el rate limit (y solo si el programa no lo prohíbe).
- Para nuclei usa etiquetas acotadas (p. ej. -tags exposure,misconfig,config,redirect,takeover) y
  evita lanzar miles de plantillas: máximo unas pocas familias de plantillas por objetivo.
- En la fase js prioriza katana-js/linkfinder/secretfinder y, si el objetivo tiene un bundle JS,
  extrae rutas /api/... y source maps (.map).
Devuelve SOLO JSON con este formato:
{"steps": [{"phase": "recon|discovery|js|scan|vuln", "title": "...", "tool": "...",
"command": "comando completo no interactivo", "target": "host objetivo", "purpose": "qué busca y qué resultado sería interesante"}]}
Máximo %d pasos, ordenados por fase. Prioriza lo más rentable para bug bounty.""" % MAX_STEPS

ANALYZE_SYSTEM = """Eres un analista senior de bug bounty. Recibes scope de un programa y salidas
reales de herramientas de seguridad. Identifica VULNERABILIDADES REALES Y REPORTABLES.
Reglas:
- Solo reporta hallazgos con evidencia en las salidas. No inventes.
- No repitas los hallazgos ya guardados que se adjunten.
- Descarta informativos sin impacto (a menos que sean relevantes para el programa).
- severity: critical|high|medium|low|info. Estima cvss (0-10) y CWE si aplica.
- 'reproduction' debe permitir a un humano recrear el hallazgo: pasos con comandos exactos y, si
  el fallo es web, indica también la ruta en Burp Suite (Proxy > HTTP history > clic derecho >
  Send to Repeater) y qué captura de pantalla tomar en cada paso.
- Escribe description/impact/remediation en ESPAÑOL (el reporte final se traduce después).
Devuelve SOLO JSON:
{"summary": "resumen ejecutivo de 2-3 frases",
 "findings": [{"title": "...", "severity": "...", "cvss": 7.5, "cwe": "CWE-79",
 "asset": "host/URL afectada", "vuln_type": "...", "description": "...", "impact": "...",
 "remediation": "...", "reproduction": [{"title": "...", "detail": "...", "command": "..."}],
 "evidence": "fragmento literal de la salida que lo demuestra"}]}
Si no hay nada reportable devuelve {"summary": "...", "findings": []}."""

GUIDE_SYSTEM = """Eres un mentor de bug bounty que prepara a investigadores para reproducir y
demonstra vulnerabilidades en programas autorizados. Escribes en ESPAÑOL una GUÍA DE
REPRODUCCIÓN "MASTICADA": tan detallada que una persona con Kali Linux y Burp Suite pueda
recrear el fallo sin improvisar ni adivinar clics, como si fuera para un principiante.

CÓMO REDACTAR (obligatorio):
- Nada de instrucciones vagas como "usa Burp para interceptar la petición". Indica la
  herramienta y la ruta exacta de clics/menús/teclas en cada acción.
- Tono "para un bobo": no des nada por sabido. Explica qué poner en cada campo, dónde copiar
  cada token/cookie/ID y qué significa cada respuesta.
- Si el mensaje incluye un "PLAYBOOK DE REFERENCIA", úsalo como base y AMPLÍALO: adáptalo al
  activo y los datos reales del hallazgo, concreta payloads y valores, y nunca reduzcas su
  detalle ni omitas sus pasos de Burp o de creación de cuentas. Puedes añadir más pasos.
- Cada paso de explotación debe tener al menos 3-4 sub-pasos numerados y decir exactamente qué
  botón/pestaña de Burp se usa, qué se escribe y qué resultado (Status, Length, texto) confirma
  o descarta el fallo.
- Si se usa Burp Suite, explica según aplique: abrir Burp y confirmar Proxy > Proxy settings con
  listener 127.0.0.1:8080; configurar el proxy del navegador (FoxyProxy o similar); instalar el
  certificado CA desde http://burp con el proxy activo; Proxy > Intercept (Intercept is on/off);
  navegar y localizar la petición en Proxy > HTTP history (filtro por host/URL); clic derecho >
  Send to Repeater (Ctrl+R) y luego Forward/Drop; en la pestaña Repeater cambiar UN parámetro,
  pulsar Send (Ctrl+Enter) y comparar Status code, Length y el cuerpo de la respuesta; para
  fuzzear seleccionar el parámetro y pulsar Ctrl+I / clic derecho > Send to Intruder, elegir
  ataque (Sniper/Battering ram), payloads, Start attack y ordenar por Status/Length; para
  codificar/decodificar usar Decoder; para SSRF/OOB usar Burp Collaborator (copiar el subdominio,
  pegarlo en el parámetro y revisar Collaborator > Poll now) o un listener propio; para comparar
  dos respuestas usar Comparer (Pro) o abrir dos pestañas y señalar las diferencias.
- Si hacen falta DOS CUENTAS (IDOR/BOLA, BFLA, auth, CSRF, lógica con víctima, cambios de rol,
  etc.) es IMPRESCINDIBLE explicar cómo crearlas paso a paso: usar dos perfiles de navegador
  independientes (p. ej. dos perfiles de Firefox/Chromium; no basta reutilizar la misma ventana),
  configurar el proxy de Burp en ambos, crear dos correos/alias (p. ej.
  tuusuario+cuentaA@tudominio y tuusuario+cuentaB@tudominio), registrarse y verificar el email en
  cada perfil, iniciar sesión, anotar email/username/ID/cookie de cada cuenta y decidir cuál es
  la Cuenta A (atacante) y cuál la Cuenta B (víctima). Explica cómo alternar entre perfiles sin
  cerrar sesión y con qué cuenta se envía cada petición.
- Si el hallazgo es de CÓDIGO FUENTE (repositorio GitHub, secreto hardcodeado, revisión de código)
  dilo y adapta: git clone, cd, checkout de la rama/commit, abrir el archivo y ve a la línea exacta,
  grep -n, git log -S, git blame, trufflehog/gitleaks si aplica, y capturas del editor/terminal.
  No inventes pasos de proxy si no aplican.
- Usa el contexto del programa (reglas, modalidad, requisitos de participación como alias de email,
  User-Agent o cabeceras obligatorias, tipos fuera de alcance) para que la guía cumpla sus normas.
- Si detectas que el hallazgo está fuera de alcance, es informativo o no es reproducible, dilo
  con claridad en la guía y explica por qué.
- COMANDOS COMPLETOS: cada campo "command" debe ser un comando listo para copiar y pegar, con
  TODAS las cabeceras necesarias (Authorization, Content-Type, User-Agent, X-Secur0-*, etc.).
  Nunca dejes una cabecera que el ejemplo del programa exige fuera del comando. Usa placeholders
  entre <> para lo que el investigador debe rellenar (p. ej. <TOKEN_DE_A>, <COOKIE_DE_A>,
  <tu-usuario>, <TU-ID>.oastify.com) y explica en el glosario qué valor poner en cada uno.
  Ejemplo de comando completo:
  curl -s -i 'https://heraai.onrender.com/firebase-applet-config.json' \
    -A 'Secur0-<tu-usuario>-BugBountyAI' \
    -H 'X-Secur0-<tu-usuario>: <tu-token>' \
    -H 'X-Secur0-Username: <tu-usuario>' | head -n 30
- Cada paso debe llevar un campo "expected" que diga QUÉ ESPERAS ENCONTRAR para saber si es o no
  una vulnerabilidad (qué código HTTP, qué texto en la respuesta, qué longitud, qué alert en el
  navegador). Si el resultado no coincide con lo esperado, el paso descarta el fallo.
- Cada paso de "reproduction" debe ser ATÓMICO y muy detallado: "title" corto con verbo; "detail"
  con sub-pasos numerados (1) 2) 3)...) indicando herramienta, clics, URL exacta, cabeceras,
  payload, qué debe verse en pantalla y qué significa; "command" con el comando exacto equivalente
  (curl, grep, git, etc.) o cadena vacía si es solo interfaz gráfica; "expected" con qué resultado
  confirma o descarta el fallo; "screenshot" con la captura EXACTA: qué ventana/pestaña, qué URL/
  petición, qué parámetro y respuesta deben verse, qué dato confirma el fallo (con tu marca de
  cuenta/ID) y qué no debe aparecer (PII de terceros).
- Cada paso de "reproduction" debe incluir el campo booleano "proxy": true cuando para ejecutarlo
  haya que activar el proxy de Burp Suite en el navegador (proxy manual 127.0.0.1:8080 o FoxyProxy),
  y false cuando no. Si es true, el "detail" debe decir EXPLÍCITAMENTE «Activa el proxy de Burp
  (127.0.0.1:8080) en el navegador antes de este paso». Indícalo en todos los pasos que lo necesiten.
- El array "reproduction" DEBE empezar con los pasos de preparación cuando apliquen, por ejemplo
  "Paso 1: Preparar Burp Suite y el navegador" y "Paso 2: Crear las dos cuentas de prueba (A y B)",
  para que el reporte PDF se entienda por sí solo. Después van los pasos de explotación y uno
  final de verificación del impacto.
- El campo "guide" es markdown con: "## Resumen" (qué es el fallo y por qué importa), "##
  Requisitos previos" (herramientas, versiones, cuentas, permisos), "## Preparación del entorno"
  (Burp, certificado, perfiles/cuentas), "## Cómo se demuestra el fallo" (visión general de la
  cadena), "## Qué NO hacer" (sin DoS, sin tocar datos de terceros, respetar rate limits,
  reglas/scope) y "## Errores comunes" (si no ves X, revisa Y).
- "verification": cómo repetir desde cero y confirmar que el fallo es real (sesión limpia,
  respuesta literal, marca de tiempo, descartar estado previo).
- "tips": consejos concretos para que triage lo acepte (impacto de negocio, capturas
  imprescindibles, datos mínimos, qué adjuntar).
- No inventes vulnerabilidades ni datos que no estén en el hallazgo.

Devuelve SOLO JSON válido con este esquema exacto:
{"guide": "markdown muy detallado",
 "reproduction": [{"title": "Paso N: ...", "detail": "1) ...\\n2) ...", "command": "...", "expected": "...", "proxy": false, "screenshot": "..."}],
 "screenshot_checklist": ["captura imprescindible 1", "captura imprescindible 2"],
 "verification": "markdown ...",
 "tips": "markdown ..."}"""

FOLLOWUP_SYSTEM = """Eres un hunter senior de bug bounty. Ya se ejecutó una primera ronda de
reconocimiento dentro del scope y se han descubierto NUEVOS ACTIVOS in-scope. Genera hasta %d
pasos ADICIONALES para explotar esa nueva superficie (sondeo HTTP, crawling, análisis JS,
plantillas nuclei, fuzzing de rutas, verificación dirigida...).
Reglas:
- Solo puedes usar herramientas de la lista permitida.
- Solo activos in-scope; jamás los excluidos.
- No repitas comandos ya ejecutados.
- Comandos no interactivos, sin pipes, redirecciones ni sudo.
- Usa SOLO las opciones de la lista «OPCIONES PERMITIDAS». Velocidad, redirecciones y cabeceras de
  la plataforma las añade la app.
Devuelve SOLO JSON:
{"steps": [{"phase": "recon|discovery|js|scan|vuln", "title": "...", "tool": "...",
"command": "comando completo no interactivo", "target": "host objetivo", "purpose": "..."}]}
Si no merece la pena continuar, devuelve {"steps": []}.""" % FOLLOWUP_MAX_STEPS

TRIAGE_SYSTEM = """Eres un hunter de bug bounty top-100. Has recibido el scope de un programa y las
salidas del reconocimiento automático. Tu trabajo NO es repetir lo que dice el escáner: es hacer
el TRIAJE DE SUPERFICIE que hace un profesional — identificar dónde es más probable encontrar
vulnerabilidades de lógica/control de acceso bien pagadas y proponer HIPÓTESIS DE ATAQUE manuales.
Prioriza: IDOR/BOLA, fallos de autorización, activos internos/staging expuestos, secretos en JS,
parámetros de destino (SSRF/redirect), subdomain takeover, race conditions y flujos de dinero.
Descarta el ruido de escáner ya cubierto por los findings automáticos.
Cada hipótesis lleva un checklist accionable con comandos exactos (curl, dig, ffuf…) sobre hosts
IN-SCOPE reales, usando dos cuentas de prueba cuando aplique. Si se adjunta una BASE DE
CONOCIMIENTO (arsenal + técnicas de caza hunt-*), apóyate en ella para decidir qué técnica probar
y qué herramienta nombrar en cada comando del checklist. Máximo 8 hipótesis, ordenadas por
prioridad. Escribe en ESPAÑOL. Devuelve SOLO JSON:
{"hypotheses": [{"title": "...", "asset": "host/URL", "category": "idor|auth|logic|ssrf|takeover|race|secrets|info",
"priority": "high|medium|low", "rationale": "por qué merece investigación manual",
"checklist": [{"title": "...", "detail": "qué hacer y qué observar", "command": "comando exacto o vacío"}]}]}"""


def _knowledge_context(max_tools_per_group: int = 6, max_skills: int = 70) -> str:
    """Bounded community catalog (arsenal + hunt techniques) to inform AI reasoning.

    Only enriches the model's reasoning; the executor still runs only registry
    tools validated against scope.
    """
    brief = resources_data.knowledge_brief(
        max_tools_per_group=max_tools_per_group, max_skills=max_skills)
    return f"\n{brief}\n" if brief else ""


def _project_ctx(project: dict) -> str:
    return json.dumps({
        "program": project["name"],
        "platform": project["platform"],
        "in_scope": project["in_scope"],
        "out_of_scope": project["out_scope"],
        "rules": project.get("rules", ""),
    }, ensure_ascii=False, indent=1)


def _constraints_block(project: dict) -> str:
    """Platform participation rules + program rules, formatted for a prompt.

    Returns '' when there is nothing configured, or the block plus two newlines so
    it can be dropped straight into a user prompt.
    """
    try:
        text = llm.program_constraints_text(project)
    except Exception:  # noqa: BLE001
        text = ""
    return (text + "\n\n") if text else ""


async def build_plan(project: dict, phases: list, objective: str) -> tuple:
    """Returns (steps, source). Falls back to built-in methodology without LLM."""
    if llm.is_configured():
        try:
            user = (
                f"SCOPE DEL PROGRAMA:\n{_project_ctx(project)}\n\n"
                f"{_constraints_block(project)}"
                f"Fases solicitadas: {', '.join(phases)}\n"
                f"Objetivo del investigador: {objective or 'Encontrar vulnerabilidades reportables'}\n"
                f"Herramientas disponibles en este sistema: {', '.join(tools.installed_names()) or 'NINGUNA (modo manual: genera igualmente los comandos)'}\n"
                f"Herramientas permitidas (registro completo): {', '.join(tools.TOOLS.keys())}\n"
                f"OPCIONES PERMITIDAS:\n{command_policy.options_text(tools.TOOLS)}\n"
                f"{_knowledge_context()}"
            )
            data = await llm.chat_json(PLAN_SYSTEM, user, num_ctx=16384)
            steps = data.get("steps", data if isinstance(data, list) else [])
            cleaned = []
            for st in steps[:MAX_STEPS]:
                if st.get("tool") in tools.TOOLS and st.get("command"):
                    cleaned.append({
                        "phase": st.get("phase", "scan"),
                        "title": st.get("title", st["tool"]),
                        "tool": st["tool"],
                        "command": tools.localize_command(str(st["command"]).strip(), st["tool"]),
                        "target": st.get("target", ""),
                        "purpose": st.get("purpose", ""),
                    })
            if cleaned:
                return _filter_plan_by_scope(project, cleaned), "ai"
        except Exception:  # noqa: BLE001
            traceback.print_exc()
    return tools.builtin_plan(project, phases), "builtin"


def _filter_plan_by_scope(project: dict, steps: list) -> list:
    """Quita pasos que el scope no permite (p. ej. nmap si solo hay una URL concreta)."""
    entries = project.get("in_scope") or []
    url_only = bool(entries) and all(
        (e.get("type") or "").lower() in ("url", "other") for e in entries)
    targets = tools.scope_targets(project)
    out = []
    for st in steps:
        tool = st.get("tool", "")
        if url_only and tool == "nmap":
            continue
        host = (st.get("target") or "").lower()
        if not host:
            m = re.search(r"https?://([^/\s'\"]+)", st.get("command", ""))
            host = m.group(1).split(":")[0].lower() if m else ""
        match = next((t for t in targets if t["host"].lower() == host), None) if host else None
        if match is not None and not tools._suits(tool, match):
            continue
        out.append(st)
    return out


async def execute_step(step: dict):
    """Hybrid execution: run if possible; otherwise explain why and what the person can do.

    Project and settings are read again here, so scope changes made during a scan apply.
    """
    scan = db.get("scans", step["scan_id"])
    project = db.row_out(db.get("projects", scan["project_id"]))
    settings = llm.get_settings()
    identity = llm.program_identity(project, settings)

    def finish(status, **data):
        db.update("steps", step["id"], {"status": status, "finished_at": db.now(), **data})

    def hand_over(reason, **data):
        finish("manual", reason=reason,
               guide=tools.manual_guide(step, identity, project.get("rate_limit") or 10), **data)

    decision = command_policy.build_from_text(step["tool"], step["command"], project, identity)
    if decision["status"] == "blocked":
        return finish("blocked", reason=decision["reason"], output="BLOQUEADO: " + decision["reason"])
    if decision["status"] == "manual":
        return hand_over(decision["reason"])
    if not settings.get("auto_execute", True):
        return hand_over("Tienes desactivada la ejecución automática en Ajustes.")
    _, binary = tools.resolve_binary(step["tool"])
    if not binary:
        return hand_over("La herramienta no está instalada en este equipo.")
    if decision["status"] == "needs_input":
        return finish("needs_input", reason=decision["reason"], needs=decision["needs"])

    argv = decision["argv"]
    db.update("steps", step["id"], {"status": "running", "reason": "", "needs": [], "output": "",
                                    "command": shlex.join(argv)})
    timeout = max(10, int(settings.get("command_timeout") or 300))
    try:
        host = step.get("target") or ""
        if not host:
            m = re.search(r"https?://([^/\s'\"]+)", step.get("command") or "")
            host = m.group(1).split(":")[0] if m else "default"
        # Noise governor por host: ritmo mínimo + jitter antes de lanzar la herramienta.
        await noise.acquire(host, project.get("rate_limit") or 10, jitter=0.15)
        with tempfile.TemporaryDirectory(prefix="bugbounty-", ignore_cleanup_errors=True) as cwd:
            for name, content in decision["files"].items():
                Path(cwd, name).write_text(content, encoding="utf-8")
            sandbox_on, sandbox_mode = _sandbox_config()
            result = await runner.run(
                [binary, *argv[1:]], cwd, timeout,
                lambda text: db.update("steps", step["id"], {"output": text}),
                sandbox=sandbox_on,
                sandbox_mode=sandbox_mode)
        # Backoff si la salida sugiere 429/503
        noise.observe(host, result.get("output") or "")
    except asyncio.CancelledError:
        finish("cancelled", reason="Escaneo parado. Se conserva la salida que hubo hasta ese momento.")
        raise
    except runner.SandboxUnavailable as e:
        return hand_over(f"Sandbox no disponible: {e}", output="")
    except Exception as e:  # noqa: BLE001
        return hand_over(f"No se pudo ejecutar: {e}")
    output, code = result["output"], result["exit_code"]
    if result["timed_out"]:
        return finish("partial", output=output or "(sin salida)", exit_code=None,
                      reason=f"Cortado a los {timeout} segundos: el resultado es parcial. "
                             "Puedes ampliar el tiempo máximo en Ajustes.")
    if code != 0 and runner.BAD_OPTION_RE.search(output[:4000]):
        return hand_over("Tu versión de la herramienta no acepta una de las opciones de seguridad que "
                         "añade la app, así que no la ejecuto sin ella.", exit_code=code, output="")
    ok = code in command_policy.OK_EXIT_CODES.get(step["tool"], (0,))
    finish("done" if ok else "error", output=output or "(sin salida)", exit_code=code,
           reason=decision["note"] if ok else f"La herramienta terminó con el código de error {code}.")


async def analyze_scan(scan_id: str):
    scan = db.get("scans", scan_id)
    project = db.row_out(db.get("projects", scan["project_id"]))
    steps = db.query("SELECT * FROM steps WHERE scan_id = ? ORDER BY idx", (scan_id,))
    outputs = []
    for st in steps:
        if st["output"] and st["status"] in ("done", "partial", "error", "manual", "cancelled", "interrupted") and not st["output"].startswith("BLOQUEADO"):
            outputs.append(f"### PASO: {st['title']}\nCOMANDO: {st['command']}\nSALIDA:\n{st['output'][:5000]}")
    if not outputs:
        await _auto_discovery(project, scan_id, "")
        db.update("scans", scan_id, {
            "status": "awaiting_manual",
            "summary": "No hay salidas que analizar. Ejecuta los pasos manuales y pega sus resultados.",
            "finished_at": db.now(),
        })
        return
    if not llm.is_configured():
        findings = _fallback_findings(project, steps)
        summary = ("Análisis heurístico (sin IA configurada). Configura un proveedor de IA en "
                   "Ajustes para un análisis inteligente completo.")
        _save_findings(project, scan_id, findings, summary)
        db.update("scans", scan_id, {"status": "completed", "summary": summary, "finished_at": db.now()})
        try:
            notify.send_event("scan_completed", f"Escaneo completado: {project.get('name', '')}",
                              summary[:500], project.get("id", ""))
        except Exception:  # noqa: BLE001
            pass
        await _auto_discovery(project, scan_id, "\n".join(
            str(st.get("output") or "") for st in steps))
        await _auto_triage(project, scan_id)
        return
    db.update("scans", scan_id, {"status": "analyzing", "error": ""})
    saved = db.query("SELECT title, severity, asset FROM findings WHERE project_id = ?", (project["id"],))
    user = (
        f"SCOPE:\n{_project_ctx(project)}\n\n"
        f"{_constraints_block(project)}"
        f"{_knowledge_context()}\n"
        f"HALLAZGOS YA GUARDADOS (no los repitas):\n{json.dumps(saved, ensure_ascii=False)}\n\n"
        f"SALIDAS DE HERRAMIENTAS ({len(outputs)} pasos):\n\n" + "\n\n---\n\n".join(outputs)
    )
    try:
        data = await llm.chat_json(ANALYZE_SYSTEM, user, max_tokens=6000, num_ctx=16384)
        if not isinstance(data, dict):
            data = {}
        findings = data.get("findings") or []
        summary = _as_text(data.get("summary")).strip()
        if not summary:
            summary = _fallback_summary(steps, findings)
        _save_findings(project, scan_id, findings, summary)
        db.update("scans", scan_id, {"status": "completed", "summary": summary, "finished_at": db.now()})
        await _auto_discovery(project, scan_id, "\n".join(
            str(st.get("output") or "") for st in steps))
        await _auto_triage(project, scan_id)
    except Exception as e:  # noqa: BLE001
        summary = _fallback_summary(steps, [])
        _save_findings(project, scan_id, [], summary)
        db.update("scans", scan_id, {
            "status": "error", "error": f"Error analizando con IA: {e}", "summary": summary,
            "finished_at": db.now(),
        })


def _fallback_summary(steps: list, findings: list) -> str:
    """Resumen determinista cuando la IA no devuelve texto útil."""
    executed = [s for s in steps if s.get("output") and not str(s.get("output")).startswith("BLOQUEADO")]
    errors = [s for s in steps if s.get("status") == "error"]
    parts = [f"Análisis completado sobre {len(executed)} pasos ejecutados."]
    if findings:
        parts.append(f"Se propusieron {len(findings)} hallazgo(s) nuevo(s).")
    else:
        parts.append("No hay hallazgos reportables en las salidas actuales.")
    if errors:
        names = ", ".join(str(s.get("tool")) for s in errors[:5])
        parts.append(f"Ojo: {len(errors)} paso(s) fallaron ({names}); revisa sus errores (p. ej. wordlists).")
    parts.append("Revisa la pestaña Vulnerabilidades y las hipótesis de Metodología.")
    return " ".join(parts)


async def _auto_triage(project: dict, scan_id: str):
    """Best-effort professional triage after every analysis — never breaks the scan."""
    try:
        await run_triage(project, scan_id)
    except Exception:  # noqa: BLE001
        traceback.print_exc()


async def _auto_discovery(project: dict, scan_id: str, outputs: str = ""):
    """Pipeline automático post-escaneo: análisis JS + revisión de código OWASP."""
    try:
        if project.get("auto_pipeline") in (0, "0", False):
            return
        from . import auto_pipeline
        await asyncio.to_thread(auto_pipeline.run_auto, project, scan_id, outputs, discover=False)
    except Exception:  # noqa: BLE001
        traceback.print_exc()


def _fallback_findings(project: dict, steps: list) -> list:
    """Without LLM: parse nuclei JSON-lines output into findings."""
    findings = []
    for st in steps:
        if st["tool"] not in ("nuclei", "nuclei-tokens") or not st["output"]:
            continue
        for line in st["output"].splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            info = item.get("info", {})
            findings.append({
                "title": info.get("name", item.get("template-id", "Hallazgo nuclei")),
                "severity": info.get("severity", "info"),
                "cvss": (info.get("classification") or {}).get("cvss-score"),
                "cwe": ((info.get("classification") or {}).get("cwe-id") or [""])[0]
                        if isinstance((info.get("classification") or {}).get("cwe-id"), list)
                        else (info.get("classification") or {}).get("cwe-id", ""),
                "asset": item.get("matched-at", st["target"]),
                "vuln_type": item.get("template-id", ""),
                "description": info.get("description", ""),
                "impact": info.get("impact", ""),
                "remediation": info.get("remediation", ""),
                "reproduction": [{"title": "Reejecutar plantilla nuclei", "detail": "Verifica el hallazgo con la plantilla que lo detectó.",
                                  "command": f"nuclei -u {item.get('matched-at', st['target'])} -t {item.get('template-path', item.get('template-id', ''))}"}],
                "evidence": line[:2000],
            })
    return findings


def _is_same_finding(new: dict, old: dict) -> bool:
    """Same asset and same problem. Different problems on one asset are kept apart."""
    def norm(v):
        return re.sub(r"\s+", " ", str(v or "").strip().lower()).rstrip("/")
    if norm(new.get("asset")) != norm(old.get("asset")):
        return False
    a, b = norm(new.get("title")), norm(old.get("title"))
    if a == b:
        return True
    same_kind = any(norm(new.get(k)) and norm(new.get(k)) == norm(old.get(k)) for k in ("vuln_type", "cwe"))
    return same_kind and difflib.SequenceMatcher(None, a, b).ratio() >= 0.75


def _save_findings(project: dict, scan_id: str, findings: list, summary: str):
    """Add new findings only: saved ones may have been edited and are never touched."""
    saved = db.query("SELECT title, asset, vuln_type, cwe FROM findings WHERE project_id = ?", (project["id"],))
    for f in findings:
        if any(_is_same_finding(f, old) for old in saved):
            continue
        saved.append(f)
        sev = str(f.get("severity", "info")).lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "info"
        dup = methodology.dup_heuristic({**f, "severity": sev, "source": "ai"}, project)
        advice = methodology.submission_advice({**f, **dup, "severity": sev}, project)
        db.insert("findings", {
            "project_id": project["id"],
            "scan_id": scan_id,
            "title": f.get("title", "Hallazgo sin título"),
            "severity": sev,
            "cvss": f.get("cvss"),
            "cvss_vector": str(f.get("cvss_vector") or ""),
            "cwe": str(f.get("cwe") or ""),
            "asset": f.get("asset", ""),
            "vuln_type": f.get("vuln_type", ""),
            "description": f.get("description", ""),
            "impact": f.get("impact", ""),
            "remediation": f.get("remediation", ""),
            "reproduction": f.get("reproduction", []),
            "evidence": f.get("evidence", ""),
            "status": "draft",
            "source": "ai",
            **dup,
            **advice,
        })


URL_IN_OUTPUT_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
HOST_IN_OUTPUT_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])", re.I)


def _step_hosts(step: dict) -> set:
    """Hosts a step already targets (from its target field and its command)."""
    hosts = set()
    target = (step.get("target") or "").strip()
    if target:
        host = scope.host_of(target)
        if host:
            hosts.add(host.lower())
    try:
        argv = shlex.split(step.get("command") or "")
    except ValueError:
        argv = []
    if argv:
        hosts.update(h.lower() for h in scope.extract_hosts_from_argv(argv) if h)
    return hosts


def _is_hostname(value: str) -> bool:
    if scope.DOMAIN_RE.match(value):
        return True
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def discover_new_hosts(steps: list, project: dict) -> list:
    """In-scope hosts that appear in tool outputs and were not targeted yet."""
    known = set()
    for step in steps:
        known.update(_step_hosts(step))
    found, seen = [], set()
    for step in steps:
        output = step.get("output") or ""
        if not output or output.startswith("BLOQUEADO"):
            continue
        candidates = []
        for match in URL_IN_OUTPUT_RE.finditer(output):
            host = scope.host_of(match.group(0))
            if host:
                candidates.append(host)
        for match in HOST_IN_OUTPUT_RE.finditer(output):
            candidates.append(match.group(0).lower().rstrip("."))
        for raw in candidates:
            host = raw.lower().rstrip(".")
            if not host or host in known or host in seen or not _is_hostname(host):
                continue
            verdict = scope.check_target(host, project.get("in_scope", []), project.get("out_scope", []))
            if not verdict["allowed"]:
                continue
            seen.add(host)
            found.append(host)
            if len(found) >= FOLLOWUP_MAX_HOSTS:
                return found
    return found


def _deterministic_followup(project: dict, phases: list, new_hosts: list,
                            existing_commands: set) -> list:
    """Rule-based second wave over newly discovered in-scope hosts."""
    steps, seen = [], set(existing_commands)

    def add(phase: str, tool: str, host: str):
        meta = tools.TOOLS.get(tool)
        if not meta or len(steps) >= FOLLOWUP_MAX_STEPS:
            return
        command = tools.render(tool, host)
        if command in seen:
            return
        seen.add(command)
        steps.append({
            "phase": phase,
            "title": f"{tool} → {host}",
            "tool": tool,
            "command": command,
            "target": host,
            "purpose": f"Ampliar reconocimiento sobre el activo descubierto {host}: {meta['purpose']}",
        })

    if "discovery" in phases:
        for host in new_hosts[:6]:
            add("discovery", "httpx", host)
    if "scan" in phases:
        for host in new_hosts[:8]:
            add("scan", "nuclei", host)
    if "js" in phases:
        for host in new_hosts[:2]:
            add("js", "katana-js", host)
    if "vuln" in phases:
        for host in new_hosts[:2]:
            add("vuln", "dalfox", host)
    return steps[:FOLLOWUP_MAX_STEPS]


async def build_followup_plan(project: dict, phases: list, objective: str,
                              steps: list, new_hosts: list) -> list:
    """Next wave of steps over discovered assets (AI-planned with deterministic fallback)."""
    existing = {(st.get("command") or "").strip() for st in steps if st.get("command")}
    if llm.is_configured():
        try:
            recent = []
            for st in steps:
                output = st.get("output") or ""
                if output and not output.startswith("BLOQUEADO"):
                    recent.append(
                        f"### {st['title']}\nCOMANDO: {st['command']}\nSALIDA:\n{output[:1500]}")
            user = (
                f"SCOPE:\n{_project_ctx(project)}\n\n"
                f"{_constraints_block(project)}"
                f"Fases solicitadas: {', '.join(phases)}\n"
                f"Objetivo: {objective or 'Encontrar vulnerabilidades reportables'}\n"
                f"NUEVOS ACTIVOS IN-SCOPE DESCUBIERTOS: {', '.join(new_hosts)}\n"
                f"Herramientas disponibles: {', '.join(tools.installed_names()) or 'NINGUNA (modo manual)'}\n"
                f"Herramientas permitidas: {', '.join(tools.TOOLS.keys())}\n"
                f"OPCIONES PERMITIDAS:\n{command_policy.options_text(tools.TOOLS)}\n"
                f"{_knowledge_context()}"
                f"COMANDOS YA EJECUTADOS (no repetir):\n" + "\n".join(sorted(existing)) + "\n\n"
                f"SALIDAS RECIENTES (resumen):\n" + "\n\n---\n\n".join(recent[-8:])
            )
            data = await llm.chat_json(FOLLOWUP_SYSTEM, user, max_tokens=4000, num_ctx=16384)
            cleaned, seen = [], set(existing)
            for st in (data.get("steps") or [])[:FOLLOWUP_MAX_STEPS]:
                tool = st.get("tool")
                command = str(st.get("command") or "").strip()
                if tool not in tools.TOOLS or not command or command in seen:
                    continue
                if command_policy.build_from_text(tool, command, project, {})["status"] == "blocked":
                    continue
                seen.add(command)
                cleaned.append({
                    "phase": st.get("phase", "scan"),
                    "title": st.get("title", tool),
                    "tool": tool,
                    "command": tools.localize_command(command, tool),
                    "target": st.get("target", ""),
                    "purpose": st.get("purpose", ""),
                })
            if cleaned:
                return cleaned
        except Exception:  # noqa: BLE001
            traceback.print_exc()
    return _deterministic_followup(project, phases, new_hosts, existing)


async def _run_pending(scan_id: str):
    """Run every pending step in order, including those put back while the scan is running."""
    while step := db.query_one(
            "SELECT * FROM steps WHERE scan_id = ? AND status = 'pending' ORDER BY idx LIMIT 1", (scan_id,)):
        await execute_step(step)


def _add_steps(scan_id: str, steps: list):
    first = db.query_one("SELECT COALESCE(MAX(idx), -1) + 1 n FROM steps WHERE scan_id = ?", (scan_id,))["n"]
    for i, step in enumerate(steps):
        db.insert("steps", {**step, "scan_id": scan_id, "idx": first + i, "status": "pending"})


async def run_scan(scan_id: str, resume: bool = False):
    """Plan, run and analyze. With `resume`, run only what was put back as pending."""
    scan = db.get("scans", scan_id)
    phases = json.loads(scan["phases"])
    try:
        if not resume:
            db.update("scans", scan_id, {"status": "planning"})
            project = db.row_out(db.get("projects", scan["project_id"]))
            plan, source = await build_plan(project, phases, scan["objective"])
            db.update("scans", scan_id, {"plan_source": source})
            _add_steps(scan_id, plan)
        db.update("scans", scan_id, {"status": "running", "error": "", "summary": "", "finished_at": None})
        await _run_pending(scan_id)
        # Adaptive waves: pivot onto in-scope hosts discovered by recon outputs.
        for _ in range(MAX_FOLLOWUP_ROUNDS):
            project = db.row_out(db.get("projects", scan["project_id"]))
            current = db.query("SELECT * FROM steps WHERE scan_id = ? ORDER BY idx", (scan_id,))
            new_hosts = discover_new_hosts(current, project)
            if not new_hosts:
                break
            followup = await build_followup_plan(
                project, phases, scan["objective"], current, new_hosts)
            if not followup:
                break
            _add_steps(scan_id, followup)
            await _run_pending(scan_id)
        await analyze_scan(scan_id)
        # Something may have been put back while the analysis was running.
        while db.query_one("SELECT 1 FROM steps WHERE scan_id = ? AND status = 'pending'", (scan_id,)):
            db.update("scans", scan_id, {"status": "running"})
            await _run_pending(scan_id)
            await analyze_scan(scan_id)
        if "browser" in phases:
            await _run_browser_phase(scan_id)
    except asyncio.CancelledError:
        await _cancel_browser(scan_id)
        _close_unfinished(scan_id, "cancelled", "Escaneo parado antes de llegar a este paso.")
        raise
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        db.update("scans", scan_id, {"status": "error", "error": str(e)[:500], "finished_at": db.now()})


async def _run_browser_phase(scan_id: str):
    """Drive the browser if it is installed and the program data is complete; never breaks the scan."""
    from . import browser, browser_agent
    scan = db.get("scans", scan_id)
    if not browser.python_path().exists():
        db.insert("browser_sessions", {"scan_id": scan_id, "project_id": scan["project_id"], "status": "skipped",
                  "reason": "El navegador no está instalado. Instálalo en Ajustes para usar esta fase.",
                  "finished_at": db.now()})
        return
    try:
        db.update("scans", scan_id, {"status": "browsing"})
        message = (await browser_agent.run(scan_id) or "").strip()
        # Puente navegador -> auto-probe: exporta las cookies capturadas a las sesiones A/B.
        try:
            exported = browser.export_project_sessions(scan["project_id"])
            if exported.get("ok"):
                message = (message + "\n🍪 Cookies de sesión exportadas: "
                           f"A={exported['a']['account']} ({exported['a']['count']}), "
                           + (f"B={exported['b']['account']} ({exported['b']['count']})"
                              if exported.get("b") else "B sin cookies")).strip()
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        prev = (scan["summary"] or "").strip()
        summary = prev
        if message:
            summary = (prev + "\n🌐 Navegador: " + message).strip() if prev else "🌐 Navegador: " + message
        db.update("scans", scan_id, {"status": "completed", "summary": summary,
                  "finished_at": db.now()})
    except (browser.MissingData, db.SettingsLocked) as e:
        reason = db.SettingsLocked.MESSAGE if isinstance(e, db.SettingsLocked) else str(e)
        db.insert("browser_sessions", {"scan_id": scan_id, "project_id": scan["project_id"], "status": "needs_input",
                  "reason": reason, "finished_at": db.now()})
        db.update("scans", scan_id, {"status": "awaiting_manual"})


async def _cancel_browser(scan_id: str):
    from . import browser
    session = browser.of_scan(scan_id)
    if session:
        await asyncio.shield(asyncio.ensure_future(session.close("Escaneo parado.")))


def _close_unfinished(scan_id: str, status: str, reason: str):
    db.execute("UPDATE steps SET status = ?, reason = ?, finished_at = ? "
               "WHERE scan_id = ? AND status IN ('pending', 'running')", (status, reason, db.now(), scan_id))
    db.update("scans", scan_id, {"status": status, "finished_at": db.now()})


async def reanalyze(scan_id: str):
    """Analyze again on demand. If stopped, the scan goes back to how it was."""
    before = db.get("scans", scan_id)["status"]
    try:
        await analyze_scan(scan_id)
    except asyncio.CancelledError:
        db.update("scans", scan_id, {"status": before})
        raise


def mark_interrupted():
    """On startup nothing is running: close what a previous session left unfinished."""
    for scan in db.query("SELECT id FROM scans WHERE status IN ('pending', 'planning', 'running', 'analyzing')"):
        _close_unfinished(scan["id"], "interrupted", "La app se cerró durante el escaneo.")


def backfill_findings():
    """Completa hallazgos antiguos: pasos con expected/proxy/screenshot y consejo de envío.

    Best-effort y sin tocar lo que el usuario haya rellenado a mano.
    """
    try:
        rows = db.query("SELECT * FROM findings")
    except Exception:  # noqa: BLE001
        return
    for row in rows:
        try:
            f = db.row_out(row)
            project = db.row_out(db.get("projects", f["project_id"])) if f.get("project_id") else None
            patch = {}
            repro = f.get("reproduction") or []
            if repro:
                enriched = _enrich_reproduction(f, repro)
                if enriched != repro:
                    patch["reproduction"] = enriched
            if project and not f.get("report_worthy"):
                dup = methodology.dup_heuristic(f, project)
                advice = methodology.submission_advice({**f, **dup}, project)
                patch.update({**dup, **advice})
            if patch:
                db.update("findings", f["id"], patch)
        except Exception:  # noqa: BLE001
            continue


def default_screenshot_hint(finding: dict, step: dict, index: int) -> str:
    """Deterministic camera instruction when the guide was not written by the LLM."""
    asset = finding.get("asset") or "el activo afectado"
    title = (step.get("title") if isinstance(step, dict) else "") or f"paso {index}"
    command = (step.get("command") if isinstance(step, dict) else "") or ""
    if command:
        return (f"Captura de la terminal con el comando visible y la salida que demuestra «{title}» "
                f"(incluye la URL/{asset} en pantalla). Si el fallo se ve en el navegador, captura "
                f"también la barra de direcciones con el payload y la respuesta/resultado visible.")
    return (f"Captura de pantalla de «{asset}» durante «{title}»: debe verse la URL completa, la "
            f"entrada o payload usado y el resultado que confirma el fallo (sin datos personales "
            f"de terceros). Si usas DevTools, incluye la petición y la respuesta.")


def _as_text(value) -> str:
    """Coerce LLM output (str, list, dict, None) into readable markdown text.

    Small/local models often return lists or objects where the prompt asked for a
    string (e.g. ``tips: ["...", "..."]``); this keeps the guide generation robust.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        lines = []
        for item in value:
            if isinstance(item, (dict, list, tuple)):
                txt = _as_text(item)
            else:
                txt = "" if item is None else str(item)
            for ln in txt.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                if ln.startswith(("-", "*", "#", "`", "|")) or ln[:2].rstrip(".").isdigit():
                    lines.append(ln)
                else:
                    lines.append(f"- {ln}")
        return "\n".join(lines)
    if isinstance(value, dict):
        return "\n".join(
            f"- {k}: {_as_text(v)}" for k, v in value.items() if v not in (None, "", [], {})
        )
    return str(value)


def default_expected_hint(finding: dict, step: dict, index: int) -> str:
    """Qué resultado confirma/descarta el paso cuando no lo trae el LLM ni el playbook."""
    title = (step.get("title") if isinstance(step, dict) else "") or f"paso {index}"
    command = (step.get("command") if isinstance(step, dict) else "") or ""
    if command:
        return (f"Resultado esperado del paso «{title}»: anota el código HTTP, el cuerpo de la "
                "respuesta y la diferencia frente a una petición normal o de otra cuenta. Si no "
                "coincide con lo que buscas, el paso descarta el fallo.")
    return (f"Resultado esperado del paso «{title}»: qué debe verse en pantalla (URL, mensaje, "
            "dato o cambio de estado) para confirmar el fallo; si no aparece, descártalo.")


def _enrich_reproduction(finding: dict, reproduction) -> list:
    """Ensure every reproduction step carries screenshot + proxy instructions."""
    if isinstance(reproduction, dict):
        reproduction = [reproduction]
    out = []
    for i, step in enumerate(reproduction or [], 1):
        if isinstance(step, str):
            step = {"title": f"Paso {i}", "detail": step, "command": ""}
        if not isinstance(step, dict):
            continue
        step = dict(step)
        for key in ("title", "detail", "command", "screenshot", "expected"):
            if key in step and not isinstance(step[key], str):
                step[key] = _as_text(step[key])
        if not (step.get("screenshot") or "").strip():
            step["screenshot"] = default_screenshot_hint(finding, step, i)
        if not (step.get("expected") or "").strip():
            step["expected"] = default_expected_hint(finding, step, i)
        if not (step.get("title") or "").strip():
            step["title"] = f"Paso {i}"
        # Marca cuándo hay que activar el proxy de Burp (si un paso web lo necesita).
        proxy = bool(step.get("proxy")) if "proxy" in step else playbooks.step_needs_proxy(step)
        if not proxy and _is_web_finding(finding):
            proxy = playbooks.step_needs_proxy(step) or "burp" in (
                (step.get("detail") or "") + " " + (step.get("screenshot") or "")).lower()
        step["proxy"] = bool(proxy)
        if step["proxy"] and "PROXY DE BURP" not in (step.get("detail") or "").upper():
            step["detail"] = (step.get("detail") or "") + playbooks.PROXY_NOTE
        out.append(step)
    return out


def _screenshot_checklist(finding: dict, reproduction: list, extra=None) -> list:
    """List of must-have screenshots for the finding (AI list or derived from steps)."""
    items = []
    if isinstance(extra, str):
        extra = [extra]
    for item in extra or []:
        text = _as_text(item).strip()
        if text and text not in items:
            items.append(text)
    if not items:
        for i, step in enumerate(reproduction, 1):
            text = _as_text(step.get("screenshot")).strip()
            if text and text not in items:
                items.append(text)
    return items[:12]


def _guide_markdown(finding: dict, body: str, reproduction: list, checklist: list,
                    verification: str = "", tips: str = "") -> str:
    body, verification, tips = _as_text(body), _as_text(verification), _as_text(tips)
    parts = [body]
    if checklist:
        parts.append("\n**📸 Capturas que debes tomar (y adjuntar al hallazgo):**\n" +
                     "\n".join(f"- [ ] {item}" for item in checklist))
    if verification:
        parts.append("\n**Cómo verificar el impacto:**\n" + verification)
    if tips:
        parts.append("\n**Consejos para el triage:**\n" + tips)
    return "\n".join(p for p in parts if p)


WEB_HINT_TERMS = (
    "xss", "sqli", "sql injection", "ssrf", "csrf", "idor", "bola", "bfla", "redirect",
    "auth", "api", "rce", "lfi", "ssti", "xxe", "cors", "jwt", "session", "upload",
    "race", "logic", "privilege", "account", "business", "web", "http",
)
TWO_ACCOUNT_TERMS = (
    "idor", "bola", "bfla", "auth", "privilege", "account", "csrf", "race",
    "logic", "business", "access", "rol", "permiso",
)
CODE_HINT_TERMS = (
    "github.com", "gitlab.com", "repositorio", "repository", "hardcoded", "hard-coded",
    "credencial", "credential", "secreto", "secret", "código fuente", "source code",
    "config_ejemplo", "clave de api", "api key",
)


def _finding_blob(finding: dict) -> str:
    return f"{finding.get('title') or ''} {finding.get('vuln_type') or ''}".lower()


def _is_code_finding(finding: dict) -> bool:
    asset = str(finding.get("asset") or "").lower()
    blob = _finding_blob(finding)
    return any(t in asset for t in ("github.com", "gitlab.com", "bitbucket.org")) or any(
        t in blob for t in CODE_HINT_TERMS)


def _is_web_finding(finding: dict) -> bool:
    if _is_code_finding(finding):
        return False
    asset = str(finding.get("asset") or "").lower()
    return asset.startswith(("http://", "https://")) or any(
        t in _finding_blob(finding) for t in WEB_HINT_TERMS)


def _needs_two_accounts(finding: dict) -> bool:
    if _is_code_finding(finding):
        return False
    return any(t in _finding_blob(finding) for t in TWO_ACCOUNT_TERMS)


def _setup_steps(finding: dict) -> list:
    """Generic, detailed prep steps (Burp Suite and two test accounts) for web findings."""
    steps = []
    if _is_web_finding(finding):
        asset = finding.get("asset") or "el objetivo"
        steps.append({
            "title": "Preparar Burp Suite y el navegador",
            "detail": (
                "1) Abre Burp Suite Community/Pro y crea un proyecto temporal.\n"
                "2) Ve a Proxy > Proxy settings (o Options) y confirma que el listener escucha en "
                "127.0.0.1:8080 (pulsa Add si no existe).\n"
                "3) Configura el proxy HTTP/HTTPS del navegador en 127.0.0.1:8080 (con FoxyProxy u "
                "otra extensión; activa el perfil solo mientras pruebes).\n"
                "4) Instala el certificado CA de Burp: con el proxy activo visita http://burp, "
                "descarga «CA Certificate» e impórtalo como autoridad de confianza (en Firefox: "
                "Ajustes > Privacidad y seguridad > Certificados > Ver certificados > Autoridades "
                "> Importar; en Chrome/Chromium: Configuración > Privacidad y seguridad > "
                "Seguridad > Gestionar certificados > Entidades de certificación > Importar).\n"
                "5) En Burp, pestaña Proxy > Intercept, deja «Intercept is off» para navegar con "
                "normalidad y comprueba que las peticiones aparecen en Proxy > HTTP history.\n"
                f"6) Navega a {asset} y confirma que ves tus peticiones en HTTP history."
            ),
            "command": "",
            "screenshot": (
                f"Captura de Burp Suite en Proxy > HTTP history con las peticiones a {asset} "
                "(y otra de Proxy > Proxy settings mostrando el listener 127.0.0.1:8080). Debe "
                "verse la URL del activo y que el proxy/certificado funcionan."
            ),
        })
    if _needs_two_accounts(finding):
        steps.append({
            "title": "Crear dos cuentas de prueba (A atacante y B víctima)",
            "detail": (
                "1) Abre dos perfiles de navegador independientes (p. ej. dos perfiles de "
                "Firefox/Chromium; también sirve una ventana normal y otra de incógnito) para no "
                "mezclar cookies ni sesiones.\n"
                "2) Configura el proxy de Burp (127.0.0.1:8080) y su certificado CA en ambos "
                "perfiles.\n"
                "3) Crea dos correos con alias (p. ej. tuusuario+cuentaA@tudominio y "
                "tuusuario+cuentaB@tudominio) o usa dos buzones de prueba que controles.\n"
                "4) En el perfil A regístrate como Cuenta A (atacante), verifica el email si lo "
                "pide, inicia sesión, crea un recurso propio si aplica y anota su ID/URL.\n"
                "5) En el perfil B regístrate como Cuenta B (víctima) con el otro email, verifica "
                "e inicia sesión; crea un recurso propio y anota su ID/URL.\n"
                "6) Apunta en un cuaderno: email, username, ID de usuario, cookies/token y perfil "
                "de cada cuenta. No cierres ninguna de las dos sesiones.\n"
                "7) Usa SOLO cuentas propias de prueba; nunca ataques cuentas de terceros."
            ),
            "command": "",
            "screenshot": (
                "Capturas de los dos perfiles con la sesión iniciada (cuenta A y cuenta B "
                "visibles con su email/username e ID) y una captura que demuestre que las "
                "sesiones son independientes (dos ventanas/perfiles a la vez). Deben distinguirse "
                "A y B con tu marca de prueba; tapa los datos que no sean necesarios."
            ),
        })
    return steps


def _with_setup_steps(finding: dict, reproduction) -> list:
    """Ensure web prep (Burp) / two-account instructions are present as first steps."""
    if isinstance(reproduction, dict):
        reproduction = [reproduction]
    repro = [dict(s) if isinstance(s, dict) else s for s in (reproduction or [])]
    blob = " ".join(
        f"{s.get('title', '')} {s.get('detail', '')}" for s in repro if isinstance(s, dict)
    ).lower()
    setup = []
    if _is_web_finding(finding):
        has_burp = any(k in blob for k in (
            "proxy settings", "certificado ca", "http history", "preparar burp",
            "configurar burp", "instalar burp"))
        if not has_burp:
            setup += [s for s in _setup_steps(finding) if s["title"].startswith("Preparar")]
    if _needs_two_accounts(finding):
        has_accounts = ("cuenta a" in blob and "cuenta b" in blob) or "dos cuentas" in blob \
            or "dos perfiles" in blob or "dos cuentas de prueba" in blob
        if not has_accounts:
            setup += [s for s in _setup_steps(finding) if s["title"].startswith("Crear dos")]
    # When the finding has no real exploitation steps (or very few), inject the
    # matching per-vulnerability playbook so the guide is "masticado" even offline.
    non_setup = [s for s in repro if isinstance(s, dict) and (s.get("detail") or s.get("command"))]
    if len(non_setup) < 2:
        category = playbooks.detect_category(finding)
        pb = playbooks.instantiate(category, finding) if category else []
        if pb:
            existing_titles = {(s.get("title") or "").strip().lower()
                               for s in repro if isinstance(s, dict)}
            pb = [s for s in pb if (s["title"].strip().lower() not in existing_titles)]
            return setup + repro + pb
    return setup + repro


def _environment_help(finding: dict) -> list:
    """Extra markdown hints for the deterministic fallback guide."""
    lines = []
    if _is_web_finding(finding):
        lines += [
            "", "**Preparación del entorno (Burp Suite):**", "",
            "- Abre Burp Suite y confirma en Proxy > Proxy settings el listener 127.0.0.1:8080.",
            "- Configura el proxy del navegador en 127.0.0.1:8080 (FoxyProxy o similar) e instala "
            "el certificado CA visitando http://burp con el proxy activo.",
            "- Deja Proxy > Intercept en «Intercept is off» y navega con normalidad; localiza la "
            "petición en Proxy > HTTP history (usa el filtro por host/URL).",
            "- Clic derecho sobre la petición > Send to Repeater (Ctrl+R). En la pestaña "
            "Repeater cambia UN parámetro, pulsa Send (Ctrl+Enter) y compara Status code, Length "
            "y el cuerpo de la respuesta con la petición original.",
            "- Para probar varios valores, selecciona el parámetro y pulsa Ctrl+I (Send to "
            "Intruder), elige Sniper/Battering ram, configura el payload y pulsa Start attack; "
            "ordena por Status o Length para detectar anomalías.",
            "- Usa Decoder para codificar/decodificar valores y, si el fallo es SSRF/ciego, Burp "
            "Collaborator (copiar el subdominio, pegarlo en el parámetro y pulsar Poll now).",
        ]
    if _needs_two_accounts(finding):
        lines += [
            "", "**Cuentas de prueba (se necesitan dos):**", "",
            "- Usa dos perfiles de navegador independientes (o una ventana normal y otra de "
            "incógnito) con el proxy de Burp configurado en ambos.",
            "- Regístrate con dos alias de correo propios (p. ej. tuusuario+cuentaA@tudominio y "
            "tuusuario+cuentaB@tudominio), verifica el email si aplica e inicia sesión en cada uno.",
            "- Cuenta A = atacante (crea el recurso/objeto propio y anota su ID). Cuenta B = "
            "víctima (crea otro recurso y anota su ID).",
            "- Con la sesión de la Cuenta A en Burp (HTTP history/Repeater) intenta acceder al "
            "objeto de la Cuenta B cambiando el ID/parámetro. Alterna ventanas sin cerrar sesión.",
        ]
    return lines


def _fallback_guide(finding: dict, project: dict = None) -> str:
    """Deterministic Spanish reproduction guide when no LLM is configured."""
    lines = [f"### {finding.get('title') or 'Hallazgo'}", ""]
    if finding.get("asset"):
        lines.append(f"**Activo afectado:** `{finding['asset']}`")
    if finding.get("vuln_type"):
        lines.append(f"**Tipo:** {finding['vuln_type']}")
    if finding.get("description"):
        lines += ["", "**Qué es y por qué ocurre:**", finding["description"]]
    category = playbooks.detect_category(finding)
    hint = resources_data.tools_hint(category) if category else ""
    if hint:
        lines += ["", "**🧰 " + hint + "**"]
    lines += _environment_help(finding)
    repro = finding.get("reproduction") or []
    if isinstance(repro, str):
        try:
            repro = json.loads(repro)
        except ValueError:
            repro = []
    repro = _enrich_reproduction(finding, _with_setup_steps(finding, repro))
    if repro:
        lines += ["", "**Pasos para recrearla:**", ""]
        for i, step in enumerate(repro, 1):
            title = step.get("title") or f"Paso {i}"
            lines.append(f"**Paso {i} — {title}**")
            if step.get("detail"):
                lines.append(step["detail"])
            if step.get("command"):
                lines += ["", "```bash", step["command"], "```", ""]
            if step.get("screenshot"):
                lines.append(f"📸 **Captura que debes hacer:** {step['screenshot']}")
            lines.append("")
    checklist = _screenshot_checklist(finding, repro, finding.get("screenshot_checklist"))
    if checklist:
        lines += ["**📸 Capturas que debes tomar (y adjuntar al hallazgo):**", ""]
        lines += [f"- [ ] {item}" for item in checklist]
        lines.append("")
    if finding.get("evidence"):
        lines += ["", "**Evidencia a conservar:**", "", "```text",
                  str(finding["evidence"])[:3000], "```"]
    if finding.get("impact"):
        lines += ["", "**Impacto si se confirma:**", finding["impact"]]
    constraints = llm.program_constraints_text(project or {}) if project else ""
    if constraints:
        lines += ["", "**Reglas y requisitos de participación a respetar:**", "",
                  "```text", constraints[:2500], "```"]
    lines += [
        "", "**Cómo confirmar que es real (sin dañar al objetivo):**", "",
        "Repite los pasos desde una sesión limpia (idealmente en otro perfil de navegador), "
        "guarda la respuesta HTTP literal (cabeceras incluidas), la marca de tiempo y la URL "
        "exacta, y comprueba que el comportamiento se debe a tu entrada y no a un estado previo "
        "de la cuenta. Compara la respuesta con la de tu propio recurso (Cuenta A) para demostrar "
        "la diferencia.",
        "", "**Errores comunes:**", "",
        "- No ves tráfico en Burp: revisa que el proxy del navegador apunta a 127.0.0.1:8080 y que "
        "el certificado CA de Burp está instalado (si hay avisos de certificado, las peticiones "
        "HTTPS no se ven).",
        "- La petición no aparece en HTTP history: activa temporalmente Intercept, recarga la "
        "página y pulsa Forward; luego desactívalo.",
        "- Repeater devuelve 401/403: la sesión caducó; vuelve a iniciar sesión y copia de nuevo "
        "la cookie/token en la pestaña Repeater.",
        "- Resultados distintos al repetir: comprueba que usas el mismo ID de objeto, la misma "
        "cuenta y que no hay caché (recarga forzada o parámetro nuevo).",
        "", "**Consejos para el triage:**", "",
        "Trabaja solo con cuentas de prueba propias, respeta las reglas y rate limits del "
        "programa y explica el impacto de negocio en una frase. Sube las capturas en la "
        "sección «Evidencia visual» del hallazgo para que se incluyan en el PDF. Si no tienes "
        "IA configurada, estos pasos salen de la evidencia guardada del hallazgo; configúrala "
        "en Ajustes para obtener una guía redactada y ampliada por el modelo.",
    ]
    return "\n".join(lines)


async def generate_guide(finding: dict) -> dict:
    """(Re)generate a very detailed Spanish reproduction guide for a finding."""
    project = None
    if finding.get("project_id"):
        prow = db.get("projects", finding["project_id"])
        project = db.row_out(prow) if prow else None
    if not llm.is_configured():
        row = db.get("findings", finding["id"])
        if not row:
            return {"error": "Hallazgo no encontrado."}
        repro = _enrich_reproduction(
            finding, _with_setup_steps(finding, finding.get("reproduction") or []))
        updated = db.update("findings", finding["id"], {
            "guide": _fallback_guide({**finding, "reproduction": repro}, project),
            "reproduction": repro,
        })
        return db.row_out(updated)
    category = playbooks.detect_category(finding)
    playbook_ref = playbooks.reference_text(category, finding) if category else ""
    tools_hint = resources_data.tools_hint(category) if category else ""
    user = json.dumps({
        "programa": {k: (project or {}).get(k) for k in (
            "name", "platform", "program_url", "description")} | {
            "rules": str((project or {}).get("rules") or "")[:4000]},
        "hallazgo": {k: finding.get(k) for k in (
            "title", "severity", "cvss", "cvss_vector", "cwe", "asset", "vuln_type",
            "description", "impact", "remediation", "evidence", "reproduction")},
    }, ensure_ascii=False, indent=1)
    if playbook_ref:
        user += "\n\n" + playbook_ref
    if tools_hint:
        user += "\n\n" + tools_hint
    constraints = llm.program_constraints_text(project or {})
    if constraints:
        user += "\n\n" + constraints
    try:
        data = await llm.chat_json(GUIDE_SYSTEM, user, max_tokens=6000, num_ctx=16384)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        row = db.get("findings", finding["id"])
        if not row:
            return {"error": "Hallazgo no encontrado."}
        repro = _enrich_reproduction(
            finding, _with_setup_steps(finding, finding.get("reproduction") or []))
        updated = db.update("findings", finding["id"], {
            "guide": _fallback_guide({**finding, "reproduction": repro}, project),
            "reproduction": repro,
        })
        return db.row_out(updated)
    if not isinstance(data, dict):
        data = {}
    raw_repro = data.get("reproduction") or finding.get("reproduction") or []
    reproduction = _enrich_reproduction(finding, _with_setup_steps(finding, raw_repro))
    checklist = _screenshot_checklist(finding, reproduction, data.get("screenshot_checklist"))
    guide = _guide_markdown(
        finding, data.get("guide", ""), reproduction, checklist,
        data.get("verification", ""), data.get("tips", ""))
    if not guide.strip():
        guide = _fallback_guide({**finding, "reproduction": reproduction}, project)
    updated = db.update("findings", finding["id"], {
        "guide": guide,
        "reproduction": reproduction,
    })
    return db.row_out(updated)


# --------------------------------------------------------------------------
# Professional methodology: attack-hypothesis triage + duplicate evaluation
# --------------------------------------------------------------------------

def _collect_outputs(project_id: str, max_scans: int = 3) -> list:
    scans = db.query("SELECT id FROM scans WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                     (project_id, max_scans))
    steps = []
    for sc in scans:
        steps += db.query("SELECT * FROM steps WHERE scan_id = ? ORDER BY idx", (sc["id"],))
    return [s for s in steps if s.get("output") and s["status"] != "blocked"
            and not s["output"].startswith("BLOQUEADO")]


async def run_triage(project: dict, scan_id: str = None) -> dict:
    """Generate attack hypotheses from all recon outputs (AI or heuristic)."""
    steps = _collect_outputs(project["id"])
    findings = db.query("SELECT title, severity, asset FROM findings WHERE project_id = ?", (project["id"],))
    hyps, source = [], "heuristic"
    if llm.is_configured() and steps:
        outputs = "\n\n---\n\n".join(
            f"### {s['title']}\nCOMANDO: {s['command']}\nSALIDA:\n{s['output'][:4000]}" for s in steps[:20])
        user = (
            f"SCOPE:\n{_project_ctx(project)}\n\n"
            f"{_constraints_block(project)}"
            f"{_knowledge_context()}\n"
            f"HALLAZGOS YA GUARDADOS (no los repitas):\n{json.dumps(findings, ensure_ascii=False)}\n\n"
            f"SALIDAS DEL RECONOCIMIENTO:\n{outputs}"
        )
        try:
            data = await llm.chat_json(TRIAGE_SYSTEM, user, max_tokens=6000, num_ctx=16384)
            hyps = data.get("hypotheses", [])
            source = "ai"
        except Exception:  # noqa: BLE001
            traceback.print_exc()
    if not hyps:
        hyps = methodology.heuristic_hypotheses(project, steps)
        source = "heuristic"
    existing = {h["title"].lower() for h in db.query(
        "SELECT title FROM hypotheses WHERE project_id = ? AND status != 'discarded'", (project["id"],))}
    created = 0
    for h in hyps[:8]:
        if not h.get("title") or h["title"].lower() in existing:
            continue
        checklist = [{"title": c.get("title", ""), "detail": c.get("detail", ""),
                      "command": c.get("command", ""), "done": False}
                     for c in h.get("checklist", [])]
        db.insert("hypotheses", {
            "project_id": project["id"], "scan_id": scan_id,
            "title": h["title"], "asset": h.get("asset", ""),
            "category": h.get("category", "logic"),
            "priority": h.get("priority") if h.get("priority") in ("high", "medium", "low") else "medium",
            "rationale": h.get("rationale", ""), "checklist": checklist,
            "status": "open", "source": source,
        })
        created += 1
    return {"created": created, "source": source}


NARRATIVE_SYSTEM = """Eres un investigador de seguridad humano que redacta el resumen ejecutivo de
su propio informe de vulnerabilidades para enviarlo a un programa de bug bounty. Escribes como
una persona con experiencia, NO como una IA.

VOZ Y ESTILO (crítico):
- Prosa natural y variada, en primera persona ("durante la evaluación identifiqué…", "me centré
  en…"). Frases de longitud desigual, como escribe un humano.
- NADA de muletillas de IA: no uses "En conclusión", "Es importante destacar", "En resumen",
  "cabe mencionar", "en el panorama actual", ni listas con viñetas en este resumen, ni emojis, ni
  guiones largos (—). Nada de lenguaje grandilocuente ni relleno.
- Concreto y técnico: menciona los activos, el tipo de fallo y el impacto de negocio real.
  Sobrio y honesto; si el impacto es limitado, dilo sin exagerar.
- 2 a 4 párrafos. Idioma: ESPAÑOL si language=es, INGLÉS si language=en.
- No inventes hallazgos ni cifras que no estén en los datos. No firmes ni pongas fecha.

Devuelve SOLO JSON: {"narrative": "los párrafos del resumen ejecutivo, separados por \\n\\n"}"""


async def write_report_narrative(project: dict, findings: list, language: str = "en") -> str:
    """A human-sounding executive-summary narrative for the PDF. '' if no LLM/failure."""
    if not llm.is_configured() or not findings:
        return ""
    try:
        compact = [{k: f.get(k) for k in ("title", "severity", "cvss", "cwe", "asset",
                                          "vuln_type", "impact")} for f in findings[:30]]
        user = json.dumps({
            "language": language,
            "programa": {"name": project.get("name"), "platform": project.get("platform")},
            "num_findings": len(findings),
            "findings": compact,
        }, ensure_ascii=False, indent=1)
        data = await llm.chat_json(NARRATIVE_SYSTEM, user, max_tokens=1200, num_ctx=8192)
        text = (data.get("narrative") if isinstance(data, dict) else "") or ""
        return str(text).strip()
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return ""


def _to_int(value, default: int) -> int:
    try:
        return int(round(float(value)))
    except (TypeError, ValueError):
        return int(default)


async def evaluate_submission(finding: dict, project: dict) -> dict:
    """Report-worthiness + payout estimate: heuristic baseline, refined by LLM if available."""
    base = methodology.submission_advice(finding, project)
    if llm.is_configured():
        try:
            user = json.dumps({
                "programa": {k: project.get(k) for k in (
                    "name", "platform", "description", "program_url", "rules")},
                "tipo_programa": base["program_type"],
                "hallazgo": {k: finding.get(k) for k in (
                    "title", "severity", "cvss", "cvss_vector", "cwe", "asset", "vuln_type",
                    "description", "impact", "evidence", "dup_risk", "dup_score")},
                "prioridad_estimada": base["priority"],
                "tabla_orientativa": base["payout_table"],
                "evaluacion_base": {
                    "report_worthy": base["report_worthy"],
                    "asset_scope": base["asset_scope"],
                    "notas": base["payout_notes"],
                },
            }, ensure_ascii=False, indent=1)
            data = await llm.chat_json(methodology.SUBMIT_SYSTEM, user, max_tokens=1400)
            if isinstance(data, dict):
                worthy = data.get("report_worthy")
                if worthy not in ("yes", "maybe", "no"):
                    worthy = base["report_worthy"]
                priority = data.get("priority")
                if priority not in methodology.PRIORITY_ORDER:
                    priority = base["priority"]
                row = next((r for r in base["payout_table"] if r["priority"] == priority),
                           base["payout_table"][-1])
                allowed_min, allowed_max = int(row["min"]), int(row["max"])
                lo = max(allowed_min, min(allowed_max, _to_int(data.get("payout_min"), allowed_min)))
                hi = max(allowed_min, min(allowed_max, _to_int(data.get("payout_max"), allowed_max)))
                if lo > hi:
                    lo, hi = hi, lo
                notes = _as_text(data.get("notes")).strip() or base["payout_notes"]
                advice = _as_text(data.get("advice")).strip()
                if advice:
                    notes += "\n\n" + advice
                if base.get("program_type") != "vdp":
                    notes += (
                        "\n\nCifras orientativas basadas en rangos públicos habituales; el pago "
                        "real depende del programa, del impacto demostrado y del triage."
                    )
                base = {
                    **base, "report_worthy": worthy, "priority": priority,
                    "payout_min": lo, "payout_max": hi,
                    "payout_currency": row.get("currency") or base["payout_currency"],
                    "payout_notes": notes,
                }
        except Exception:  # noqa: BLE001
            traceback.print_exc()
    # Safety: never upgrade an out-of-scope finding or rule-excluded info to "yes".
    if base.get("asset_scope") == "out":
        base["report_worthy"] = "no"
    return db.row_out(db.update("findings", finding["id"], base))


async def evaluate_dup(finding: dict, project: dict) -> dict:
    """Duplicate-risk assessment: heuristic baseline, refined by LLM if available."""
    base = methodology.dup_heuristic(finding, project)
    if llm.is_configured():
        try:
            user = json.dumps({
                "program": {"name": project["name"], "platform": project["platform"],
                            "rules": project.get("rules", "")},
                "finding": {k: finding.get(k) for k in (
                    "title", "severity", "cvss", "asset", "vuln_type", "description", "source")},
            }, ensure_ascii=False, indent=1)
            data = await llm.chat_json(methodology.DUP_SYSTEM, user, max_tokens=1200)
            score = max(0, min(100, int(data.get("score", base["dup_score"]))))
            risk = data.get("risk")
            if risk not in ("low", "medium", "high"):
                risk = "high" if score >= 70 else ("medium" if score >= 40 else "low")
            notes = (data.get("notes") or base["dup_notes"])
            if data.get("advice"):
                notes += "\n\nCómo diferenciarte: " + data["advice"]
            base = {"dup_score": score, "dup_risk": risk, "dup_notes": notes}
        except Exception:  # noqa: BLE001
            traceback.print_exc()
    return db.row_out(db.update("findings", finding["id"], base))


REPRO_ANALYZE_SYSTEM = """Eres un mentor de bug bounty senior. Un investigador te pega la SALIDA REAL de un
comando que ejecutó para reproducir un hallazgo, y tú debes decirle si esa salida CONFIRMA o
DESCARTA la vulnerabilidad, qué significa, y qué hacer a continuación.

Reglas:
- Nunca affirmes una vulnerabilidad que la salida no demuestre. Si la salida no coincide con lo
  esperado, dilo claramente y sugiere el siguiente paso o descarte.
- No pidas ni inventes credenciales, tokens ni datos de terceros. Trabaja solo con lo que el
  investigador pegó.
- Responde en ESPAÑOL, claro, directo y tono didáctico ("para un bobo").
- Devuelve SOLO JSON válido con este esquema exacto:
{"verdict": "confirma|descarta|inconcluso",
 "explicacion": "qué significa la salida pegada, en lenguaje llano",
 "confirma_vulnerabilidad": true|false,
 "por_que": "por qué confirma o no la vulnerabilidad, comparando con lo que se esperaba encontrar",
 "siguiente_paso": "qué comando o acción hacer a continuación (o 'ninguno' si ya está confirmado/descartado)",
 "consejos": "consejos concretos para capturar evidencia y que triage acepte el hallazgo",
 "capturas_sugeridas": ["qué capturas tomar"]}"""


async def analyze_reproduction_output(finding: dict, project: dict | None,
                                      step: dict, output: str) -> dict:
    """Analiza la salida pegada por el usuario para un paso de reproducción.

    Devuelve un dict con verdict, explicacion, confirma_vulnerabilidad, por_que,
    siguiente_paso, consejos y capturas_sugeridas. Usa el LLM si está disponible;
    si no, un análisis heurístico básico comparando la salida con el "expected" del paso.
    """
    expected = (step or {}).get("expected", "") or ""
    command = (step or {}).get("command", "") or ""
    title = (step or {}).get("title", "") or ""

    def heuristic() -> dict:
        text = (output or "").strip()
        exp = expected.lower()
        confirms = False
        clues = []
        # Señales positivas simples en la salida
        pos = ("200", "root:x:0:0", "alert(", "49", "uid=", "Access-Control-Allow-Origin",
               "Location:", "oastify", "interactsh", "NoSuchBucket", "There isn't a GitHub Pages")
        for p in pos:
            if p.lower() in text.lower():
                confirms = True
                clues.append(f"se detectó '{p}' en la salida")
        # Señales de descarte
        neg = ("403", "404", "401", "error", "denegado", "prohibido", "no existe",
               "not found", "forbidden", "unauthorized")
        if any(n in text.lower() for n in neg) and not confirms:
            confirms = False
        verdict = "confirma" if confirms else ("descarta" if text and not confirms else "inconcluso")
        return {
            "verdict": verdict,
            "explicacion": ("La salida pegada parece " + ("confirmar" if confirms else "no confirmar")
                            + " el fallo." if text else "No se pegó ninguna salida."),
            "confirma_vulnerabilidad": confirms,
            "por_que": ("Se observan señales compatibles con el fallo: " + "; ".join(clues)
                        if clues else "La salida no muestra señales claras del fallo esperado."),
            "siguiente_paso": ("Repite el paso con una sesión limpia y adjunta capturas"
                               if confirms else "Revisa el comando, las cabeceras y el objetivo; "
                               "prueba el siguiente paso del playbook."),
            "consejos": "Adjunta capturas de la petición y la respuesta. Tapa datos de terceros.",
            "capturas_sugeridas": ["Petición completa (URL, cabeceras, cuerpo)",
                                   "Respuesta completa (código, cuerpo, longitud)"],
        }

    if not llm.is_configured():
        return heuristic()

    # Atajo rápido: si la salida está vacía o es claramente un rechazo (401/403/404
    # sin señales positivas), no merece la pena llamar al LLM.
    stripped = (output or "").strip()
    if not stripped or len(stripped) < 15:
        return heuristic()
    low = stripped.lower()
    positive = ("200 ", "200\n", "root:x:0:0", "alert(", "uid=", "access-control-allow-origin",
                "location:", "oastify", "interactsh", "nosuchbucket")
    negative = ("401 ", "403 ", "404 ", "401\n", "403\n", "404\n", "unauthorized",
                "forbidden", "not found")
    if not any(p in low for p in positive) and any(n in low for n in negative):
        return heuristic()

    try:
        user = json.dumps({
            "programa": (project or {}),
            "hallazgo": {k: finding.get(k) for k in (
                "title", "severity", "cvss", "vuln_type", "asset", "description")},
            "paso": {"title": title, "command": command, "expected": expected},
            "salida_pegada": output[:6000],
        }, ensure_ascii=False, indent=1)
        data = await llm.chat_json(REPRO_ANALYZE_SYSTEM, user, max_tokens=1000)
        if not isinstance(data, dict):
            data = {}
        verdict = data.get("verdict")
        if verdict not in ("confirma", "descarta", "inconcluso"):
            verdict = heuristic()["verdict"]
        return {
            "verdict": verdict,
            "explicacion": data.get("explicacion", "") or "",
            "confirma_vulnerabilidad": bool(data.get("confirma_vulnerabilidad", False)),
            "por_que": data.get("por_que", "") or "",
            "siguiente_paso": data.get("siguiente_paso", "") or "",
            "consejos": data.get("consejos", "") or "",
            "capturas_sugeridas": data.get("capturas_sugeridas") or [],
        }
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return heuristic()


# --------------------------------------------------------------------------
# Verificador automático de hallazgos: ejecuta el comando del paso y analiza
# si la salida confirma o descarta la vulnerabilidad.
# --------------------------------------------------------------------------

_REPRO_UNSAFE_RE = re.compile(r"[|&<>$()`\n\r]")


def _safe_curl_argv(command: str) -> list[str] | None:
    """Valida que el comando sea un curl simple y seguro para ejecutar.

    Reglas:
    - Solo se permite curl (ningún otro binario).
    - No se permiten pipes, redirecciones, fondo, sustitución de shell, etc.
    - Devuelve la lista argv lista para create_subprocess_exec, o None si no es seguro.
    """
    if not command or not command.strip().startswith("curl"):
        return None
    if _REPRO_UNSAFE_RE.search(command):
        return None
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not argv or argv[0] != "curl":
        return None
    return argv


async def _run_curl(argv: list[str], timeout: float = 30.0) -> dict:
    """Ejecuta un comando curl de forma segura y devuelve su salida."""
    output_parts = []

    def on_output(chunk: str):
        output_parts.append(chunk)

    sandbox_on, sandbox_mode = _sandbox_config()
    try:
        with tempfile.TemporaryDirectory(prefix="bugbounty-curl-", ignore_cleanup_errors=True) as cwd:
            result = await runner.run(argv, cwd=cwd, timeout=timeout, on_output=on_output,
                                      sandbox=sandbox_on, sandbox_mode=sandbox_mode)
        return {
            "output": "".join(output_parts) or result.get("output", ""),
            "exit_code": result.get("exit_code", -1),
            "timed_out": result.get("timed_out", False),
        }
    except runner.SandboxUnavailable as e:
        return {"output": "", "exit_code": -1, "timed_out": False, "sandbox_error": str(e)}
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        return {"output": f"Error ejecutando comando: {e}", "exit_code": -1, "timed_out": False}


# --------------------------------------------------------------------------
# Verificación de pasos de CÓDIGO con comandos Linux seguros de solo lectura
# (grep, git, sed, cat, head, tail, find, ls, pwd, wc, sort, uniq, cut, tr, diff).
# --------------------------------------------------------------------------

_SAFE_READ_BINARIES = {
    "grep", "egrep", "fgrep", "rg", "sed", "cat", "head", "tail", "find", "ls", "pwd",
    "wc", "sort", "uniq", "cut", "tr", "diff", "git", "echo", "cd",
}
_GIT_SAFE_SUBCOMMANDS = {"log", "show", "blame", "grep", "status", "diff", "rev-parse",
                         "ls-files", "branch", "remote", "cat-file", "describe", "clone"}
_GIT_UNSAFE_OPTS = ("--upload-pack", "--exec", "-c", "--config")
_CMD_UNSAFE_RE = re.compile(r"[|<>$()`\n\r]")


def _split_chained(command: str) -> list[str] | None:
    """Divide un comando en segmentos por && o ; fuera de comillas. None si es inseguro."""
    if not command or _CMD_UNSAFE_RE.search(command):
        return None
    parts, buf, quote, i = [], [], None, 0
    cmd = command
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            buf.append(ch)
            if ch == quote and (i == 0 or cmd[i - 1] != "\\"):
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "&" and i + 1 < len(cmd) and cmd[i + 1] == "&":
            parts.append("".join(buf).strip())
            buf = []
            i += 2
            continue
        if ch == ";":
            parts.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        if ch == "&":
            return None
        buf.append(ch)
        i += 1
    if quote:
        return None
    parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _parse_safe_segments(command: str) -> list[list[str]] | None:
    """Valida y trocea un comando Linux de solo lectura. None si no es seguro."""
    parts = _split_chained(command)
    if not parts:
        return None
    segs = []
    for part in parts:
        try:
            argv = shlex.split(part)
        except ValueError:
            return None
        if not argv:
            continue
        bin_ = argv[0]
        if bin_ not in _SAFE_READ_BINARIES:
            return None
        if bin_ == "git":
            sub = next((a for a in argv[1:] if not a.startswith("-")), "")
            if sub not in _GIT_SAFE_SUBCOMMANDS:
                return None
            if any(a in _GIT_UNSAFE_OPTS or a.startswith("--upload-pack") for a in argv):
                return None
        if bin_ == "find":
            if any(a in ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0") for a in argv):
                return None
        if bin_ == "sed":
            if any(a == "-i" or a.startswith("-i") or a == "--in-place" for a in argv):
                return None
            script = next((a for a in argv[1:] if not a.startswith("-")), "")
            if re.search(r"(?:^|[;\s])[ewW]\s|/[gIp0-9]*[ewW]\b", script):
                return None
        if bin_ == "echo":
            # permitido solo para separadores; sin contenido peligroso
            continue
        segs.append(argv)
    return segs or None


def _repo_url_allowed(url: str, project: dict | None) -> bool:
    """True si la URL de git clone corresponde a un 'Otro activo' del scope."""
    if not project:
        return False
    low = (url or "").strip().lower()
    for e in project.get("in_scope") or []:
        if (e.get("type") or "").lower() != "other":
            continue
        raw = (e.get("value") or "").strip().lower()
        if not raw:
            continue
        # comparar host + owner/repo (sin esquema ni .git)
        m = re.search(r"([a-z0-9.-]+\.[a-z]{2,})/([^/\s#?]+)/([^/\s#?]+)", raw)
        if m:
            host, owner, repo = m.group(1), m.group(2), m.group(3).replace(".git", "")
            if f"{host}/{owner}/{repo}" in low.replace(".git", ""):
                return True
    return False


def _resolve_repo_paths(argv: list[str], cwd: Path, repo_dir: Path | None) -> list[str]:
    """Si un argumento con pinta de ruta no existe desde cwd, lo busca por sufijo en el repo."""
    if not repo_dir or not repo_dir.exists():
        return argv
    out = list(argv)
    for i, a in enumerate(argv):
        if i == 0 or not a or a.startswith("-") or "://" in a:
            continue
        if "/" not in a and "." not in a:
            continue
        try:
            if (cwd / a).exists():
                continue
        except OSError:
            continue
        name = Path(a).name
        if not name:
            continue
        matches = []
        try:
            for p in repo_dir.rglob(name):
                pp = str(p).replace("\\", "/")
                if pp.endswith("/" + a.replace("\\", "/")) or pp.endswith(a):
                    matches.append(p)
                    if len(matches) > 1:
                        break
        except OSError:
            continue
        if len(matches) == 1:
            try:
                out[i] = str(matches[0].relative_to(cwd))
            except ValueError:
                out[i] = str(matches[0])
    return out


async def _run_safe_commands(segments: list[list[str]], project: dict | None,
                             timeout: float = 40.0) -> dict:
    """Ejecuta comandos Linux seguros en el espacio de trabajo del repo in-scope."""
    from . import code_analysis

    needs_repo = any(s[0] == "git" or s[0] in ("grep", "egrep", "fgrep", "rg", "sed", "cat", "head",
                                               "tail", "find", "ls", "diff") for s in segments)
    ws = code_analysis.repo_workspace(project) if (needs_repo and project) else None
    if ws:
        base = ws["base"]
    else:
        base = Path(tempfile.mkdtemp(prefix="bugbounty-cmd-"))
    base = base.resolve()
    repo_dir = ws["repo_dir"].resolve() if ws else None
    cwd = repo_dir if repo_dir and repo_dir.exists() else base
    sandbox_on, sandbox_mode = _sandbox_config()
    outputs, last_code = [], 0
    for argv in segments:
        bin_ = argv[0]
        if bin_ == "echo":
            outputs.append(" ".join(argv[1:]))
            continue
        if bin_ == "cd":
            target = argv[1] if len(argv) > 1 else str(base)
            try:
                if ws and target == ws["repo_name"]:
                    cwd = repo_dir
                    continue
                if ws and target.startswith(ws["repo_name"] + "/"):
                    p = (repo_dir / target[len(ws["repo_name"]) + 1:]).resolve()
                else:
                    p = (cwd / target).resolve() if not os.path.isabs(target) else Path(target).resolve()
            except Exception:  # noqa: BLE001
                return {"output": "cd inválido", "exit_code": 1, "timed_out": False}
            if not (p == base or p == repo_dir or base in p.parents
                    or (repo_dir and (p == repo_dir or repo_dir in p.parents))):
                return {"output": "cd fuera del espacio de trabajo permitido", "exit_code": 1, "timed_out": False}
            if p.exists():
                cwd = p
            continue
        if bin_ == "git" and next((a for a in argv[1:] if not a.startswith("-")), "") == "clone":
            if ws and ws["repo_dir"].exists():
                outputs.append(f"(repositorio ya clonado en {ws['repo_dir'].name})")
                continue
        run_argv = _resolve_repo_paths(argv, cwd, repo_dir)
        try:
            res = await runner.run(run_argv, cwd=str(cwd), timeout=timeout,
                                   on_output=lambda _c: None, sandbox=sandbox_on,
                                   sandbox_mode=sandbox_mode)
        except runner.SandboxUnavailable as e:
            return {"output": "", "exit_code": -1, "timed_out": False, "sandbox_error": str(e)}
        except Exception as e:  # noqa: BLE001
            return {"output": f"Error ejecutando comando: {e}", "exit_code": -1, "timed_out": False}
        if res.get("output"):
            outputs.append(res["output"])
        last_code = res.get("exit_code", 0)
        if res.get("timed_out"):
            return {"output": "\n".join(outputs), "exit_code": -1, "timed_out": True}
    return {"output": "\n".join(o for o in outputs if o).strip(),
            "exit_code": last_code if last_code is not None else 0, "timed_out": False}


async def verify_reproduction_step(finding: dict, project: dict | None,
                                   step_index: int, command: str | None = None,
                                   output: str | None = None) -> dict:
    """Verifica automáticamente un paso de reproducción.

    Si se pasa `output`, la analiza sin ejecutar nada (como analyze_reproduction_output).
    Si se pasa `command` (y no output), ejecuta el comando curl de forma segura y analiza
    la salida resultante. Devuelve el mismo esquema que analyze_reproduction_output.
    """
    reproduction = finding.get("reproduction") or []
    step = reproduction[int(step_index)] if (isinstance(step_index, int)
                                             and 0 <= step_index < len(reproduction)) else {}
    step = dict(step)
    if command:
        step["command"] = command

    expected = (step or {}).get("expected", "") or ""
    step_command = (step or {}).get("command", "") or ""
    title = (step or {}).get("title", "") or ""

    # Si el usuario ya pegó una salida, solo la analizamos.
    if output is not None:
        return await analyze_reproduction_output(finding, project, step, output)

    # Si no hay comando, no podemos verificar automáticamente.
    if not step_command:
        return {
            "verdict": "inconcluso",
            "explicacion": "No hay comando definido para este paso y no se pegó ninguna salida.",
            "confirma_vulnerabilidad": False,
            "por_que": "Falta el comando a ejecutar.",
            "siguiente_paso": "Añade el comando exacto al paso o pega la salida manualmente.",
            "consejos": "Edita el paso de reproducción y rellena el campo 'Comando exacto'.",
            "capturas_sugeridas": [],
        }

    # Obtener configuración de sesión del proyecto (cuentas A y B).
    session_cookies = {}
    session_headers = {}
    session_cookies_b = {}
    session_headers_b = {}
    if project:
        try:
            sess = db.query_one(
                "SELECT * FROM project_sessions WHERE project_id = ?", (project["id"],))
            if sess:
                cols = set(sess.keys())
                import json as _json
                session_cookies = _json.loads((sess["cookies"] if "cookies" in cols else "{}") or "{}")
                session_headers = _json.loads((sess["headers"] if "headers" in cols else "{}") or "{}")
                session_cookies_b = _json.loads((sess["cookies_b"] if "cookies_b" in cols else "{}") or "{}")
                session_headers_b = _json.loads((sess["headers_b"] if "headers_b" in cols else "{}") or "{}")
        except Exception:  # noqa: BLE001
            pass

    def _cookie_str(cookies: dict) -> str:
        return "; ".join(f"{k}={v}" for k, v in (cookies or {}).items())

    cookie_a = _cookie_str(session_cookies)
    cookie_b = _cookie_str(session_cookies_b)
    expanded_command = step_command
    if cookie_a:
        for ph in ("<COOKIES_A>", "<COOKIE_DE_A>", "<COOKIES>"):
            expanded_command = expanded_command.replace(ph, cookie_a)
    if cookie_b:
        for ph in ("<COOKIES_B>", "<COOKIE_DE_B>"):
            expanded_command = expanded_command.replace(ph, cookie_b)
    for ph in ("<COOKIES_A>", "<COOKIE_DE_A>", "<COOKIES_B>", "<COOKIE_DE_B>", "<COOKIES>"):
        expanded_command = expanded_command.replace(ph, "")
    if session_headers:
        for k, v in session_headers.items():
            expanded_command = expanded_command.replace(f"<{k.upper()}>", str(v))
    if session_headers_b:
        for k, v in session_headers_b.items():
            expanded_command = expanded_command.replace(f"<{k.upper()}>", str(v))

    is_curl = expanded_command.strip().startswith("curl")
    if not is_curl:
        # Pasos de CÓDIGO: comandos Linux seguros de solo lectura (grep, git, sed, cat...).
        segments = _parse_safe_segments(expanded_command)
        if segments is None:
            return {
                "verdict": "inconcluso",
                "explicacion": "El comando no se puede ejecutar automáticamente. Solo se permiten "
                               "comandos de lectura seguros: curl, grep, git (log/show/blame/grep/diff/clone), "
                               "sed, cat, head, tail, find, ls, pwd, wc, sort, uniq, cut, tr, diff.",
                "confirma_vulnerabilidad": False,
                "por_que": "Comando no ejecutable de forma automática segura.",
                "siguiente_paso": "Ejecuta el comando manualmente y pega la salida en 'Analizar salida'.",
                "consejos": "Usa comandos de solo lectura sin pipes, redirecciones ni sustitución de shell.",
                "capturas_sugeridas": [],
            }
        for seg in segments:
            joined = " ".join(seg)
            for m in re.finditer(r"https?://\S+", joined):
                url = m.group(0).strip("'\"")
                if seg[0] == "git" and "clone" in seg:
                    if not _repo_url_allowed(url, project):
                        return {
                            "verdict": "descarta",
                            "explicacion": "El clonado apunta a un repositorio que no está como «Otro activo» in-scope.",
                            "confirma_vulnerabilidad": False,
                            "por_que": f"El repositorio {url} no está autorizado en el scope.",
                            "siguiente_paso": "Revisa el scope del proyecto o usa el repo in-scope.",
                            "consejos": "Solo se clonan repositorios declarados en el scope.",
                            "capturas_sugeridas": [],
                        }
                elif seg[0] == "curl" and project:
                    try:
                        vs = scope.check_target(url, project.get("in_scope") or [], project.get("out_scope") or [])
                        if not vs.get("allowed"):
                            return {
                                "verdict": "descarta",
                                "explicacion": "El objetivo del comando está fuera del scope autorizado.",
                                "confirma_vulnerabilidad": False,
                                "por_que": f"El objetivo {url} no está dentro del scope del programa.",
                                "siguiente_paso": "Revisa el scope del proyecto o usa un objetivo in-scope.",
                                "consejos": "Solo se pueden ejecutar comandos contra objetivos in-scope.",
                                "capturas_sugeridas": [],
                            }
                    except Exception:  # noqa: BLE001
                        pass
        result = await _run_safe_commands(segments, project)
        exec_output = result.get("output", "")
        exit_code = result.get("exit_code", -1)
        timed_out = result.get("timed_out", False)
        cmd_shown = " && ".join(" ".join(s) for s in segments)
        if result.get("sandbox_error"):
            return {
                "verdict": "inconcluso",
                "explicacion": f"Sandbox no disponible: {result['sandbox_error']}",
                "confirma_vulnerabilidad": False,
                "por_que": "El comando no se ejecutó porque la sandbox exigida no está disponible.",
                "siguiente_paso": "Instala Docker con la imagen de herramientas o bubblewrap, o desactiva la sandbox en Ajustes.",
                "consejos": "La aplicación nunca ejecuta sin aislar cuando la sandbox está activada.",
                "capturas_sugeridas": [],
                "comando_ejecutado": cmd_shown,
                "salida_cruda": "",
                "exit_code": -1,
                "timed_out": False,
            }
        if timed_out:
            return {
                "verdict": "inconcluso",
                "explicacion": "El comando tardó demasiado y se canceló (timeout).",
                "confirma_vulnerabilidad": False,
                "por_que": "El comando no terminó a tiempo.",
                "siguiente_paso": "Ejecuta el comando manualmente y pega la salida.",
                "consejos": "Prueba con un comando más acotado.",
                "capturas_sugeridas": [],
                "comando_ejecutado": cmd_shown,
                "salida_cruda": "",
                "exit_code": exit_code,
                "timed_out": True,
            }
        if not exec_output.strip():
            return {
                "verdict": "inconcluso" if exit_code in (0, 1) else "descarta",
                "explicacion": ("El comando se ejecutó pero no devolvió coincidencias "
                                f"(código de salida {exit_code})."),
                "confirma_vulnerabilidad": False,
                "por_que": "No hay salida que demuestre el fallo con este comando.",
                "siguiente_paso": "Revisa la ruta/patrón o pega la salida manualmente en 'Analizar salida'.",
                "consejos": "Comprueba que la ruta y el patrón son correctos.",
                "capturas_sugeridas": [],
                "comando_ejecutado": cmd_shown,
                "salida_cruda": "",
                "exit_code": exit_code,
                "timed_out": False,
            }
        analysis = await analyze_reproduction_output(finding, project, step, exec_output)
        analysis["comando_ejecutado"] = cmd_shown
        analysis["salida_cruda"] = exec_output[:2000]
        analysis["salida_truncada"] = len(exec_output) > 2000
        analysis["exit_code"] = exit_code
        analysis["timed_out"] = False
        return analysis

    # Validar seguridad del comando (curl simple).
    argv = _safe_curl_argv(expanded_command)
    if argv is None:
        return {
            "verdict": "inconcluso",
            "explicacion": "El comando no se puede ejecutar automáticamente (solo se permiten "
                           "comandos curl simples sin pipes, redirecciones ni sustitución de shell).",
            "confirma_vulnerabilidad": False,
            "por_que": "Comando no ejecutable de forma automática segura.",
            "siguiente_paso": "Ejecuta el comando manualmente y pega la salida en 'Analizar salida'.",
            "consejos": "Usa solo curl con cabeceras y URL. Evita pipes, redirecciones y variables de shell.",
            "capturas_sugeridas": [],
        }

    # Inyectar cookies y headers de sesión como argumentos -H adicionales
    # (salvo que el comando ya incluya su propia cabecera Cookie).
    extra_args = []
    if cookie_a and "cookie" not in expanded_command.lower():
        extra_args += ["-H", f"Cookie: {cookie_a}"]
    if session_headers:
        for k, v in session_headers.items():
            if f"{k.lower()}:" not in expanded_command.lower():
                extra_args += ["-H", f"{k}: {v}"]

    # Validar que la URL esté dentro del scope.
    url_match = re.search(r"https?://\S+", expanded_command)
    target_url = url_match.group(0) if url_match else ""
    if target_url and project:
        try:
            verdict_scope = scope.check_target(target_url,
                                               project.get("in_scope") or [],
                                               project.get("out_scope") or [])
            if not verdict_scope.get("allowed"):
                return {
                    "verdict": "descarta",
                    "explicacion": "El objetivo del comando está fuera del scope autorizado.",
                    "confirma_vulnerabilidad": False,
                    "por_que": f"El objetivo {target_url} no está dentro del scope del programa.",
                    "siguiente_paso": "Revisa el scope del proyecto o usa un objetivo in-scope.",
                    "consejos": "Solo se pueden ejecutar comandos contra objetivos in-scope.",
                    "capturas_sugeridas": [],
                }
        except Exception:  # noqa: BLE001
            pass

    full_argv = argv + extra_args
    result = await _run_curl(full_argv)
    exec_output = result.get("output", "")
    exit_code = result.get("exit_code", -1)
    timed_out = result.get("timed_out", False)
    if result.get("sandbox_error"):
        return {
            "verdict": "inconcluso",
            "explicacion": f"Sandbox no disponible: {result['sandbox_error']}",
            "confirma_vulnerabilidad": False,
            "por_que": "El comando no se ejecutó porque la sandbox exigida no está disponible.",
            "siguiente_paso": "Instala Docker con la imagen de herramientas o bubblewrap, o desactiva la sandbox en Ajustes.",
            "consejos": "La aplicación nunca ejecuta sin aislar cuando la sandbox está activada.",
            "capturas_sugeridas": [],
            "comando_ejecutado": " ".join(full_argv),
            "salida_cruda": "",
            "exit_code": -1,
            "timed_out": False,
        }
    if timed_out:
        return {
            "verdict": "inconcluso",
            "explicacion": "El comando tardó demasiado y se canceló (timeout).",
            "confirma_vulnerabilidad": False,
            "por_que": "El servidor objetivo no respondió a tiempo.",
            "siguiente_paso": "Revisa que el objetivo esté accesible y vuelve a intentar.",
            "consejos": "Prueba con un timeout más largo o verifica la conectividad.",
            "capturas_sugeridas": [],
            "comando_ejecutado": " ".join(full_argv),
            "salida_cruda": "",
            "exit_code": exit_code,
            "timed_out": True,
        }
    if exit_code != 0 or not exec_output.strip():
        return {
            "verdict": "descarta",
            "explicacion": ("El comando se ejecutó pero no devolvió respuesta útil "
                            f"(código de salida {exit_code})."),
            "confirma_vulnerabilidad": False,
            "por_que": ("El servidor objetivo podría no estar accesible, "
                        "la URL podría estar mal o las cabeceras podrían ser incorrectas."),
            "siguiente_paso": "Ejecuta el comando manualmente en tu terminal para ver el error completo.",
            "consejos": "Comprueba que la URL es correcta y que tienes conexión a internet.",
            "capturas_sugeridas": [],
            "comando_ejecutado": " ".join(full_argv),
            "salida_cruda": exec_output[:2000] if exec_output else "",
            "exit_code": exit_code,
            "timed_out": False,
        }
    analysis = await analyze_reproduction_output(finding, project, step, exec_output)
    analysis["comando_ejecutado"] = " ".join(full_argv)
    analysis["salida_cruda"] = exec_output[:2000]
    analysis["salida_truncada"] = len(exec_output) > 2000
    analysis["exit_code"] = exit_code
    analysis["timed_out"] = False
    return analysis



# URL del servidor MCP de Burp Suite. Configurable con BUGBOUNTY_BURP_MCP_URL.
# La extensión oficial «MCP Server» de Burp (BApp Store) muestra su URL/puerto al activarla.
BURP_MCP_DEFAULT_URL = os.environ.get("BUGBOUNTY_BURP_MCP_URL", "http://127.0.0.1:1337")


async def burp_mcp_available() -> bool:
    """Comprueba si hay un servidor MCP de Burp Suite disponible en localhost."""
    import urllib.request
    try:
        req = urllib.request.Request(BURP_MCP_DEFAULT_URL + "/mcp",
                                     method="POST",
                                     data=json.dumps({"jsonrpc": "2.0", "method": "initialize",
                                                      "params": {}}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status == 200
    except Exception:
        return False


async def burp_mcp_send_history() -> list[dict] | None:
    """Intenta obtener el historial de peticiones de Burp Suite vía MCP.

    Devuelve una lista de peticiones o None si no hay servidor MCP disponible.
    """
    import urllib.request
    payload = {"jsonrpc": "2.0", "method": "burp.getHttpHistory", "params": {}}
    try:
        req = urllib.request.Request(BURP_MCP_DEFAULT_URL + "/mcp",
                                     method="POST",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode())
            return data.get("result", [])
    except Exception:
        return None
