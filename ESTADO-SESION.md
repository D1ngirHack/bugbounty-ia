# 🛡 BugBounty AI — Estado de la sesión (24 dic 2026)

## Repositorio
- **GitHub**: https://github.com/D1ngirHack/bugbounty-ia.git (rama `main`)
- **Último commit de código**: `be04054`
- **287 tests backend OK** (15 omitidos sin entorno de navegador; suite del proxy 15/15 y e2e Playwright 9/9 en `.venv-navegador`) · frontend compila · servidor en `http://127.0.0.1:8000`

## Proyectos reales en la base de datos

| Proyecto | ID | Scope | Hallazgos | Hipótesis |
|---|---|---|---|---|
| HERA - VDP(Secur0) | `aa9d2071eef7` | `https://heraai.onrender.com/` (web) | 0 | 14 |
| The Hackers Labs — VDP (Secur0) | `c5321e80d52f` | `github.com/CuriosidadesDeHackers/TheHackersLabs-Academy` (repo) | 4 | 1 |
| Prueba analizar salida | `ff6ac7a7b643` | `*.test-scope.com` | 1 | 0 |
| Demo — Example Corp | `e63fc302ede9` | ejemplo ficticio | 2 | 0 |
| K Health — HackerOne (práctica) | `605784f64522` | `*.khealth.com` y `*.khealth-test.com` (CSV+JSON; 5 excl. + 6 guardias) | 0 | 0 |

## Lo que se ha construido en total

### Funcionalidad principal
- Scope estricto (wildcard, CIDR, URLs, rutas, exclusiones, "Otro activo" para repos)
- **Checklist de configuración al importar el scope**: extrae del texto los requisitos de
  participación (email/alias, User-Agent, cabeceras HTTP obligatorias, rate limit y cuentas de
  prueba), detecta la plataforma mencionada y los compara con la configuración actual (apodo,
  correo de pruebas, reglas de la plataforma del proyecto y rate limit). La tarjeta
  «⚙️ Configuración que debes revisar» muestra Configurado / Falta configurar / Aviso / Nota,
  enlaza a Ajustes y el botón «Aplicar configuración detectada» guarda email, User-Agent y
  cabeceras en `platform_rules[plataforma]` y ajusta `rate_limit`; ignora correos de
  soporte/INCIBE, cabeceras prohibidas y límites sin número. Endpoints `GET
  /api/projects/{id}/requirements` y `POST /api/projects/{id}/requirements/apply`; Ajustes admite
  editar las reglas de la plataforma `otro`.
- **Importación de archivos de scope**: «📎 Cargar archivo» acepta `.txt`, CSV de HackerOne y JSON
  de Burp. El CSV usa `eligible_for_submission` y el JSON `target.scope.include/exclude`; respeta
  `Ineligible`, conserva instrucciones y no confunde menor recompensa con exclusión. En el texto de
  HackerOne reconoce `<username>@wearehackerone.com` y el sufijo `(h1)` del User-Agent.
- Extractor de requisitos: detecta `User-Agent: [..] (h1)` aunque la misma línea mencione
  «User-Agent» de forma explicativa; test de regresión en `test_scope_requirements.py`.
- Agente IA híbrido (plan → ejecutar → pivotar → analizar) con 22 herramientas
- Navegador autónomo opcional (Playwright + mitmproxy, instala desde Ajustes)
- IA configurable: OpenAI / Anthropic / Ollama / CLI (Claude/Codex/Gemini)

### Guías y reproducción
- 21 playbooks de vulnerabilidad ("masticados") con Burp paso a paso, dos cuentas,
  comandos con cabeceras, campo `expected` (qué esperar encontrar), proxy marcado
- Guía IA por hallazgo (markdown + pasos JSON)
- Galería de 58 payloads en 21 categorías + payloads sugeridos según el tipo
- Tour guiado por proyecto (5 pasos, progreso, localStorage)

### Confirmación automática de vulnerabilidades (auto-probe)
- **IDOR/BOLA confirmado cruzado A/B** (con cookies de las dos cuentas)
- CORS mal configurado (Origin reflejado + credenciales)
- Ficheros/secretos expuestos (source maps, .env, firebase-config, claves)
- Endpoints sin autenticación con datos sensibles (JSON)
- Revisión de código OWASP Top 10 A01–A10 para repos in-scope

### Pipeline automático
- Análisis JS (endpoints, sourcemaps, configs, secretos) → hipótesis
- Auto-probe activo → hallazgos con evidencias
- Triaje IA → hipótesis priorizadas
- Toggle `auto_pipeline` por proyecto (activo por defecto)

### Evidencias y auditoría
- Evidencias HTTP/comando/nota ligadas al hallazgo
- Auto-guardado al verificar/retest
- HAR import/export
- Importar desde Burp MCP
- **Grabador de tráfico del navegador (🌐 Tráfico)**: el proxy MITM guarda cada
  petición/respuesta in-scope con cabeceras, cuerpos (20 KB), tiempos, estado,
  cuenta y errores; visor con filtros (host/método/cuenta/estado/texto), detalle
  con «Copiar como cURL», export HAR 1.2 / JSON, vaciado y «adjuntar como
  evidencia» a un hallazgo. Secretos (contraseñas, cookies, tokens, campos
  `password=`/`token=`…) redactados antes de guardar.
- Bitácora de exploración + cobertura por activo
- Gate de aprobación humana con auditoría
- **Cifrado ampliado** (`BUGBOUNTY_KEY_FILE`): evidencias (`finding_evidence`, `findings.evidence`),
  sesiones A/B (`project_sessions`), cookies (`browser_cookies`), ajustes y valores de `kv`
  (claves de API, MCP, webhook); transparente al leer/escribir y cifra lo antiguo al arrancar

### Automatización de cuentas
- **Auto-crear A y B** desde ajustes (`POST /api/projects/{id}/accounts/auto`)
  con emails de la plataforma (ej. Secur0: `[alias]@imnotahacker.com`)
- Navegador autónomo registra/inicia sesión con las cuentas
- Proxy MITM captura cookies por cuenta → export automático a sesiones A/B
- Auto-probe IDOR cruza las sesiones

### Integraciones
- Burp Suite MCP (cliente + status/history)
- Cliente MCP genérico (HTTP/SSE, JSON-RPC) con UI en Ajustes (añadir/editar/borrar/probar)
- Notificaciones webhook (finding_created, approval_requested, scan_completed) con UI en Ajustes
- **Sandbox Docker o bubblewrap** (`sandbox_mode`: `auto`/`docker`/`bwrap`) con imagen
  `bugbounty-ai-tools` (`backend/sandbox/Dockerfile`), contenedor efímero sin privilegios,
  límites de CPU/memoria/PIDs, fallo cerrado si está activa y no hay sandbox; cubre herramientas,
  `curl` y comandos de solo lectura del verificador. Estado/build desde Ajustes
  (`/api/sandbox/status`, `/api/sandbox/build`).
- Noise governor por host (rate limit + jitter + backoff 429/503)
- Export JSON / Markdown / CSV
- Reintento robusto de JSON del LLM

### Documentación
- README.md muy completo
- SECURITY.md (cifrado de ajustes/evidencias/sesiones, sandbox y tratamiento del tráfico capturado)
- CHANGELOG.md con los cambios sin publicar
- `docs/Guia-Uso-BugBounty-AI.pdf` (~60 páginas, profesional, incluye §9.5 grabador de tráfico,
  §4.7 cifrado ampliado, §4.8 sandbox Docker/bwrap y §4.9 MCP)
- `docs/Practica-K-Health-HackerOne.pdf` (12 páginas): práctica real del 24-dic-2026 con el
  programa K Health de HackerOne: proyecto, importación CSV+JSON, checklist de participación,
  cuentas A/B, 2 HEAD in-scope con `BugBountyAI (h1)`, verificación de scope y capturas. También
  disponible en Reportes PDF del proyecto y en `Proyectos/K Health — HackerOne (práctica)/`.
- `docs/Guia-Profesional-Para-Tontos.pdf` (~16 páginas, para principiantes)

### Tests
- Backend: 287 tests (15 omitidos sin navegador) incluyendo `test_private_evidence.py` (cifrado),
  `test_sandbox.py` (selección docker/bwrap/auto, argv, limpieza, endpoints, fallo cerrado) y
  `test_scope_requirements.py` (extracción ES/EN, HackerOne/Burp, checklist, endpoints y validaciones)
- Proxy del navegador: 15/15
- E2E Playwright (`frontend/tests/`): 9/9 — privacidad de Ajustes y flujos de proyecto/Ajustes
  (verificación+evidencias, gate de aprobación, HAR, tráfico adjunto, MCP, webhook, sandbox,
  checklist de configuración y carga de CSV de HackerOne)

## Puntuación actual: 9,1 / 10

- Como **copiloto**: 9,4 — muy completo
- Como **descubridor autónomo**: 7,8 — mejora constante pero no llega a ARTEX

## Qué quedaría para otro día

### Prioridad alta
_(Las 4 prioridades altas de la sesión anterior están completadas: cifrado de evidencias/tokens,
sandbox Docker, UI de MCP/webhooks/sandbox y tests e2e Playwright.)_

### Prioridad media
1. Lógica de negocio automática (pagos, cupones, race conditions → requieren POST)
2. Cuentas A/B completas con verificación de email automática
3. Conector ARTEX como servicio externo (REST/MCP, sin fusionar código — AGPL)
4. Caché de LLM para reducir latencia de Ollama
5. Notificaciones multicanal (Telegram, Slack, email)

### Ideas analizadas pero no integradas
- **ARTEX** (https://github.com/BaaRai/ARTEX): plataforma Go+Postgres+Docker autónoma,
  AGPL-3.0, demasiado pesada para fusionar. Se tomaron ideas (evidencias, grafo de
  exploración, approval gate, noise governor, MCP genérico, sandbox) y se
  reimplementaron en Python sin copiar código.

## Cómo seguir

```bash
cd /home/kali/Desktop/Hacking/bugbounty-ai
cd backend && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ../frontend && npm run dev   # http://localhost:5173
```

Ambos proyectos reales están limpios (sin datos de prueba).
