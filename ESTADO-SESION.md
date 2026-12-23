# 🛡 BugBounty AI — Estado de la sesión (23 dic 2026)

## Repositorio
- **GitHub**: https://github.com/D1ngirHack/bugbounty-ia.git (rama `main`)
- **Último commit de código**: `62530e1`
- **249 tests backend OK** (15 omitidos sin entorno de navegador; suite del proxy 15/15 en `.venv-navegador`) · frontend compila · servidor en `http://127.0.0.1:8000`

## Proyectos reales en la base de datos

| Proyecto | ID | Scope | Hallazgos | Hipótesis |
|---|---|---|---|---|
| HERA - VDP(Secur0) | `aa9d2071eef7` | `https://heraai.onrender.com/` (web) | 0 | 14 |
| The Hackers Labs — VDP (Secur0) | `c5321e80d52f` | `github.com/CuriosidadesDeHackers/TheHackersLabs-Academy` (repo) | 4 | 1 |
| Prueba analizar salida | `ff6ac7a7b643` | `*.test-scope.com` | 1 | 0 |
| Demo — Example Corp | `e63fc302ede9` | ejemplo ficticio | 2 | 0 |

## Lo que se ha construido en total

### Funcionalidad principal
- Scope estricto (wildcard, CIDR, URLs, rutas, exclusiones, "Otro activo" para repos)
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

### Automatización de cuentas
- **Auto-crear A y B** desde ajustes (`POST /api/projects/{id}/accounts/auto`)
  con emails de la plataforma (ej. Secur0: `[alias]@imnotahacker.com`)
- Navegador autónomo registra/inicia sesión con las cuentas
- Proxy MITM captura cookies por cuenta → export automático a sesiones A/B
- Auto-probe IDOR cruza las sesiones

### Integraciones
- Burp Suite MCP (cliente + status/history)
- Cliente MCP genérico (HTTP/SSE, JSON-RPC)
- Notificaciones webhook (finding_created, approval_requested, scan_completed)
- Noise governor por host (rate limit + jitter + backoff 429/503)
- Sandbox opcional con bubblewrap
- Export JSON / Markdown / CSV
- Reintento robusto de JSON del LLM

### Documentación
- README.md muy completo
- `docs/Guia-Uso-BugBounty-AI.pdf` (~50 páginas, profesional)
- `docs/Guia-Profesional-Para-Tontos.pdf` (~16 páginas, para principiantes)
- SECURITY.md (cifrado opcional de ajustes)

## Puntuación actual: 8,8 / 10

- Como **copiloto**: 9,2 — muy completo
- Como **descubridor autónomo**: 7,4 — mejora constante pero no llega a ARTEX

## Qué quedaría para otro día

### Prioridad alta
1. **Cifrar evidencias/tokens** en SQLite (hoy van sin cifrar)
2. **Sandbox Docker** con imagen de herramientas (hoy solo bwrap)
3. **UI de Ajustes** para MCP servers y webhooks (hoy solo por API)
4. **Tests e2e** (Playwright) para verificar, evidencia, gate, HAR, MCP

### Prioridad media
6. Lógica de negocio automática (pagos, cupones, race conditions → requieren POST)
7. Cuentas A/B completas con verificación de email automática
8. Conector ARTEX como servicio externo (REST/MCP, sin fusionar código — AGPL)
9. Caché de LLM para reducir latencia de Ollama
10. Notificaciones multicanal (Telegram, Slack, email)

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
