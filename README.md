<h1 align="center">🛡 BugBounty AI</h1>

<p align="center">
  <strong>Plataforma autoalojada de bug bounty autorizado con un agente de IA:</strong><br>
  planifica el reconocimiento, ejecuta herramientas <em>dentro del scope</em>, analiza los
  resultados, documenta las vulnerabilidades y genera <strong>reportes PDF profesionales</strong>
  listos para enviar.
</p>

<p align="center">
  <a href="https://github.com/D1ngirHack/bugbounty-ia/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/D1ngirHack/bugbounty-ia/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-blue">
  <img alt="Node" src="https://img.shields.io/badge/node-18%2B-green">
  <img alt="Licencia" src="https://img.shields.io/badge/licencia-MIT-purple">
  <img alt="Aplicación autoalojada" src="https://img.shields.io/badge/aplicación-autoalojada-blue">
</p>

<p align="center"><img src="docs/guia-assets/01-dashboard.png" alt="Panel de BugBounty AI" width="820"></p>

Un agente de IA (OpenAI, Anthropic, Ollama local **o tu propia suscripción de Claude/Codex/Gemini**)
convierte un scope en un flujo completo: **recon → análisis → hipótesis de ataque → vulnerabilidades
→ reporte**. La aplicación se ejecuta en tu equipo (FastAPI + React + SQLite) y tiene interfaz en español.

> **Privacidad.** Si eliges una IA en la nube, el proveedor recibe los datos que la aplicación
> envía para el análisis, incluido el contenido de páginas consultadas por el navegador.
> Por defecto se guardan **sin cifrar** las claves de API, las contraseñas de prueba, las evidencias
> y las sesiones/cookies capturadas. Puedes [cifrar los ajustes, claves, contraseñas, evidencias,
> sesiones A/B, cookies e integraciones](SECURITY.md#cifrado-opcional-de-ajustes) con
> `BUGBOUNTY_KEY_FILE`.

> ⚠️ **Uso responsable**: esta herramienta es exclusivamente para programas de bug bounty y tests
> autorizados. El motor de scope bloquea cualquier objetivo fuera de lo permitido, pero tú eres
> responsable de cumplir las reglas de cada programa (rate limits, técnicas prohibidas, etc.).

## 📑 Índice

- [Funcionalidades](#-funcionalidades)
- [Guía para principiantes (PDF "para tontos")](#-guía-para-principiantes-pdf-para-tontos)
- [Tour guiado por proyecto](#-tour-guiado-por-proyecto)
- [Capturas](#-capturas)
- [Metodología profesional](#-metodología-profesional-v11)
- [Playbooks de vulnerabilidad](#-playbooks-de-vulnerabilidad)
- [Arquitectura](#-arquitectura)
- [¿Kali Linux o Windows?](#-kali-linux-o-windows)
- [Arranque](#-arranque)
- [Configuración de la IA](#-configuración-de-la-ia)
- [Flujo de trabajo](#-flujo-de-trabajo)
- [Barreras de seguridad](#-barreras-de-seguridad-integradas)
- [Créditos y recursos de la comunidad](#-créditos-y-recursos-de-la-comunidad)
- [Licencia](#-licencia)
- [Historial de cambios](CHANGELOG.md)

## ✨ Funcionalidades

- **Proyectos por programa**: cada programa tiene su scope, reglas, escaneos, hallazgos y reportes.
- **Scope estricto**: in-scope / out-of-scope con soporte de wildcard (`*.example.com`), dominios,
  URLs, IPs (v4/v6) y rangos CIDR. Las exclusiones siempre ganan. Una URL con ruta
  (`https://api.example.com/v1`) autoriza solo esa ruta. Probador de scope integrado y límite de
  peticiones por segundo por proyecto (10 por defecto).
- **Importar scope con IA**: pega el texto del scope tal cual aparece en la plataforma (incluidas
  exclusiones y reglas) o carga un `.txt`, el **CSV de scope de HackerOne** o el **JSON de scope de
  Burp** (`target.scope.include/exclude`). La IA extrae los activos del texto libre; los CSV/JSON se
  interpretan de forma determinista, respetando `eligible_for_submission`, `include` y `exclude`.
  Sin IA configurada funciona un extractor heurístico. Nada se guarda hasta que lo revisas y pulsas
  «Guardar scope».
- **Checklist de configuración al importar el scope**: la app detecta en el texto los requisitos de
  participación (email/alias de registro, User-Agent, cabeceras HTTP obligatorias, rate limit y
  cuentas de prueba) y los compara con tu configuración actual (apodo, correo de pruebas, reglas
  de la plataforma y límite del proyecto). La tarjeta «Configuración que debes revisar» indica qué
  falta o no coincide, enlaza a Ajustes y con un clic guarda esos valores en las reglas de la
  plataforma del proyecto y ajusta el rate limit. Entiende formas habituales de HackerOne como
  `<username>@wearehackerone.com` y «append `(h1)` to your user-agent» (lo guarda como
  `[user-agent] (h1)`). Ignora correos de soporte/INCIBE y cabeceras prohibidas, y no inventa un
  límite numérico si el programa no lo da.
- **Agente de IA (modo híbrido)**:
  1. La IA recibe el scope y genera un plan de ataque por fases (recon → superficie web → JS →
     escaneo → verificación), con un máximo de 16 pasos.
  2. Si la herramienta está instalada (p. ej. en Kali) y la app puede hacer cumplir los límites del
     programa, la ejecuta. Si no, se abre la ventana **«Te toca a ti»**: explica por qué, te da el
     comando y recoge el resultado. Si falta un dato, te lo pide y continúa sola.
  3. **⏹ Parar escaneo** cierra la herramienta en marcha y sus procesos, y conserva lo encontrado.
  4. **Pivoting adaptativo**: tras la primera ronda, el agente extrae de las salidas los hosts
     nuevos que estén in-scope (subdominios, URLs…) y lanza hasta 2 rondas adicionales (máx. 8
     pasos cada una) de httpx / nuclei / katana-js / dalfox sobre ellos. La IA planifica estas
     rondas; sin IA se usa una regla determinista.
- **Navegador autónomo (opcional, v1.3)**: en la fase **Navegador**, la IA abre un navegador real
  y recorre la web del programa para encontrar fallos de lógica y de control de acceso (IDOR/BOLA)
  que las herramientas no ven, iniciando sesión con **cuentas de prueba** y comparando qué ve cada
  una. Todo su tráfico pasa por un **proxy propio** que comprueba el scope en cada petición (también
  en HTTPS), inyecta las cabeceras del programa y limita la velocidad. Te **pide permiso** en la
  ventana «Te toca a ti» antes de registrarse, enviar un formulario o modificar datos, y **nunca**
  paga ni borra; los CAPTCHA y la verificación por SMS te los pasa a ti. Se instala por separado
  desde **Ajustes** (no es necesario para el resto de la app).
- **IA configurable**: OpenAI (GPT), Anthropic (Claude) u Ollama local por API key, **o tu propia
  suscripción vía CLI** — Claude (`claude`), Codex/ChatGPT (`codex`) y Gemini (`gemini`): la app
  ejecuta el CLI ya instalado y con tu sesión iniciada y le pasa el prompt (sin API key ni coste
  por token). El comando es editable en Ajustes (admite los tokens `{prompt}` y `{model}`) y
  «Probar conexión» lo valida. Sin IA configurada, la app usa una metodología integrada y sigue
  siendo funcional.
- **Reglas del programa por plataforma**: en Ajustes defines los requisitos de participación de
  cada plataforma (alias de email, User-Agent y cabeceras obligatorias, reglas extra). Cuando un
  proyecto usa esa plataforma, la app añade el User-Agent y las cabeceras a cada comando que ejecuta,
  y la IA tiene en cuenta el resto en planes y guías (p. ej. Secur0: `[alias]@imnotahacker.com`, `Secur0-[username]-[user-agent]`,
  `X-Secur0-Username: [username]`). El token `[username]` se sustituye por tu apodo.
- **Reportes narrativos**: el resumen ejecutivo lo redacta el modelo con voz humana (sin muletillas
  de IA), la portada lleva el nombre del proyecto y tu apodo, y el PDF se copia a la carpeta del
  proyecto. Configura tu apodo en Ajustes (por defecto `d1ngirhack`).
- **Ayudas en la interfaz**: paneles «¿Qué hago aquí?» en Escaneos y Metodología (incluido el aviso
  de programas que no permiten escaneo automático) y un **primer de Burp Suite desde cero** en cada
  guía de reproducción (cómo instalar, configurar el proxy y el certificado, llegar a HTTP history /
  Repeater / Intruder, inyectar las cabeceras obligatorias con Match & Replace, usar dos cuentas).
- **Carpeta de trabajo por proyecto en disco**: al crear un proyecto se genera
  `Proyectos/<nombre del proyecto>/` junto a la app, con subcarpetas `evidencias/` (copia de las
  capturas que subes) y `reportes/` (copia de cada PDF que generas), para tener ordenados los
  ficheros de cada programa y un sitio donde clonar/descargar lo que necesites. Los proyectos
  existentes reciben su carpeta al arrancar el backend.
- **Vulnerabilidades persistentes**: severidad, CVSS y vector, CWE, activo, descripción, impacto,
  remediación, evidencia y pasos de reproducción. Estados: borrador → verificado → reportado →
  aceptado…
- **Guías de reproducción "masticadas" en español (paso a paso total)**: generadas por IA a
  partir de cada hallazgo. Cuando el fallo es web, indican la ruta exacta de clics en **Burp
  Suite** (listener 127.0.0.1:8080, certificado CA, Proxy > HTTP history, clic derecho > Send to
  Repeater, cambiar un parámetro y Send, Send to Intruder, Decoder, Collaborator), cómo **crear y
  usar dos cuentas de prueba** (dos perfiles, alias de correo, cuenta A atacante / B víctima), o
  cómo actuar ante un hallazgo de código (clone, archivo y línea, grep, git log -S). Cada paso
  lleva detalle numerado, comando exacto, **qué esperas encontrar** para confirmar o descartar el
  fallo y una instrucción explícita de **qué captura de pantalla tomar** (campo `screenshot`). Los
  pasos de preparación (Burp, dos cuentas) se incluyen como primeros pasos para que el PDF sea
  autocontenido. Sin IA se genera una guía determinista con estas mismas instrucciones de
  Burp/cuentas y las capturas requeridas.
- **Pegar salida de comando y recibir análisis** (`POST /api/findings/{id}/analyze-output`): en
  cada paso de reproducción hay un cuadro para pegar la salida de la terminal o de Burp. La app te
  dice si esa salida **confirma o descarta** el fallo, por qué, qué hacer a continuación y qué
  capturas tomar. Funciona con IA (Ollama/OpenAI) y con análisis heurístico si no hay IA
  configurada.
- **Revisión de código con OWASP Top 10 (2021)** (`POST /api/projects/{id}/code-review` y pestaña
  **🧑‍💻 Código**): para repositorios declarados como «Otro activo» en el scope, clona el repo
  in-scope (solo lectura) y busca patrones de A01–A10: control de acceso (AllowAny, fields=`__all__`,
  IDOR), criptografía (SECRET_KEY hardcodeada, MD5/SHA1, verify=False), inyección (SQL crudo,
  eval/exec, shell=True, SSTI, deserialización), diseño inseguro (DEBUG=True por defecto, flujos de
  simulación), misconfiguración (ALLOWED_HOSTS `*`, CORS abierto, cookies inseguras, secretos
  expuestos), componentes desactualizados (requirements/package.json), autenticación (JWT sin
  verificar), integridad (pickle/yaml), logging (A09 informativo) y SSRF. Crea hallazgos borrador
  con evidencia y pasos `grep`.
- **Verificación automática de pasos con comandos Linux seguros** (`POST /api/findings/{id}/verify`):
  además de `curl` (con cookies/headers del proyecto y validación de scope), ahora ejecuta comandos
  de **solo lectura** para pasos de código o sistema: `grep`, `git` (log/show/blame/grep/diff/clone
  del repo in-scope), `sed`, `cat`, `head`, `tail`, `find`, `ls`, `pwd`, `wc`, `sort`, `uniq`,
  `cut`, `tr`, `diff` y `cd` dentro del espacio de trabajo del repo. Rechaza pipes, redirecciones,
  `$()`, `rm`, `shell`, opciones peligrosas de `find`/`sed`/`git` y cualquier URL fuera del scope.
- **Playbooks por tipo de vulnerabilidad** (`backend/app/playbooks.py`): cuando un hallazgo no
  trae pasos propios, la app detecta su clase (IDOR/BOLA, BFLA, SSRF, SQLi, XSS, open redirect,
  SSTI, LFI/traversal, XXE, auth/JWT, reset de contraseña, CSRF, subida de archivos, RCE, CORS,
  race condition, subdomain takeover, secretos, lógica de negocio, deserialización insegura) e
  inyecta un guion de explotación concreto: qué pestaña/botón de Burp usar (Repeater, Intruder,
  Collaborator), el payload exacto, el comando `curl`/`sqlmap`/`jwt_tool` equivalente **con todas
  las cabeceras necesarias**, la captura a tomar en cada paso y **qué esperas encontrar** para
  confirmar el fallo. Para IDOR calcula incluso el ID de la «víctima» (tu ID + 1) en el comando de
  PoC. Con IA, ese mismo playbook se pasa al modelo como referencia que debe **ampliar y adaptar**
  al hallazgo real, nunca reducir.
- **¿Merece la pena enviarlo? + pago orientativo P1–P5**: cada hallazgo muestra una recomendación
  (✅ envíalo / 🤔 revísalo / 🚫 no lo envíes), su prioridad P1–P5 derivada del CVSS, un rango de
  pago orientativo por plataforma (HackerOne, Bugcrowd, Intigriti, YesWeHack, Synack o genérico) y
  una tabla P1–P5 con la fila actual destacada. Tiene en cuenta la modalidad del programa (los
  **VDP sin recompensa** aparecen con 0 y se recomienda enviar por reputación), si el activo está
  dentro o fuera de scope, el riesgo de duplicado, hallazgos informativos/de escáner y las reglas
  de exclusión del programa. El botón «🧠 Reevaluar con IA» refina la recomendación y las cifras
  (siempre acotadas a la tabla y sin prometer pagos). Los avisos son solo orientativos.
- **Evidencias de tráfico y retest** (`/api/findings/{id}/evidence`, `/retest`): cada hallazgo
  guarda una **bitácora de evidencias** (petición/respuesta HTTP, comando/salida o nota) que se
  rellena automáticamente al usar `⚡ Verificar automáticamente` / `🔁 Retest` y también a mano.
  El retest vuelve a ejecutar el paso, guarda nueva evidencia y actualiza `retest_count` y
  `last_retest_verdict`. También se puede **importar una entrada de HTTP history de Burp MCP**
  (`POST /api/findings/{id}/evidence/from-burp`). Con la opción **«Pedir aprobación humana»** del
  proyecto activada, `verify`/`retest` devuelven una solicitud pendiente que se aprueba o rechaza
  con `POST /api/approvals/{id}/decide` y queda auditada en `GET /api/projects/{id}/approvals`.
- **Cobertura y bitácora de exploración** (`GET /api/projects/{id}/coverage`): resumen por activo
  (hallazgos, verificados, hipótesis confirmadas/descartadas, checklists) y registro de eventos
  (creación de hallazgos, hipótesis convertidas, verificaciones, retests, evidencias, code-review).
  Exportación a **JSON / Markdown / CSV** con `GET /api/projects/{id}/export?format=...`.
- **Pipeline automático de descubrimiento** (`backend/app/auto_pipeline.py`): al terminar cada
  análisis de escaneo (si el proyecto tiene `auto_pipeline`, activo por defecto) se ejecutan
  automáticamente el **análisis JS** (endpoints `/api/...`, source maps, configs, secretos → hipótesis)
  y la **revisión de código OWASP Top 10** de repositorios in-scope, y después el triaje. También
  bajo demanda: `POST /api/projects/{id}/auto-discover` y botón **🚀 Descubrimiento automático** en
  la pestaña Cobertura.
- **Sesiones de las Cuentas A y B (IDOR/BFLA automático)**: en 🔐 Configurar sesión del proyecto
  puedes guardar cookies y headers de **dos cuentas de prueba** (A atacante / B víctima). El
  verificador sustituye `<COOKIE_DE_A>`/`<COOKIES_B>` en los comandos y el auto-probe cruza ambas
  sesiones sobre la misma URL y sobre IDs±1: si A y B reciben los mismos datos sensibles del mismo
  objeto, crea un hallazgo **IDOR/BOLA confirmado** (high) con las dos evidencias request/response.
- **Auto-probe activo y seguro** (`backend/app/autoprobe.py`): tras el análisis JS, prueba
  automáticamente la superficie descubierta con GET de bajo impacto (valida scope y aplica rate
  limit): source maps y configs sensibles expuestos (`.env`, firebase-applet-config, swagger…),
  secretos en JS, endpoints sin autenticación que devuelven datos sensibles (JSON), **CORS mal
  configurado** (Origin reflejado + credenciales) y **posible IDOR** ID±1 usando las cookies de
  sesión del proyecto. Crea hallazgos con evidencia request/response y pasos de reproducción.
- **Sandbox Docker o bubblewrap (opcional)**: ajuste `sandbox` (o `BUGBOUNTY_SANDBOX=1`) y selector
  `sandbox_mode` (`auto`, `docker` o `bwrap`) en **Ajustes → 🧱 Sandbox**. En modo Docker cada
  herramienta se ejecuta en un contenedor efímero sin privilegios (`--cap-drop ALL`,
  `--security-opt no-new-privileges`, raíz de solo lectura, límites de CPU/memoria/PIDs y solo la
  carpeta de la tarea montada en `/work`), con la imagen de herramientas `bugbounty-ai-tools`
  (`backend/sandbox/Dockerfile`). La UI muestra el estado de Docker/bubblewrap y permite construir la
  imagen (`GET /api/sandbox/status`, `POST /api/sandbox/build`). Si la sandbox está activada y no hay
  ninguna disponible, el paso queda en manual y **nunca se ejecuta sin aislar**; `auto` prefiere
  Docker y cae a `bwrap`. También cubre `curl` y los comandos de solo lectura del verificador.
  Desactivado por defecto.
- **Reintento robusto de JSON del LLM**: `llm.chat_json` reintenta una vez si la respuesta no es
  JSON válido y tolera comas finales/comentarios de modelos pequeños.
- **HAR import/export y Burp MCP**: importa un HAR de Burp (`POST /api/findings/{id}/evidence/from-har`,
  filtrando por scope) como evidencias HTTP, expórtalas como HAR 1.2
  (`GET /api/findings/{id}/evidence/export?format=har`) o adjunta entradas del historial de Burp MCP.
- **Grabador de tráfico del navegador (pestaña 🌐 Tráfico)**: el proxy MITM del navegador
  autónomo registra cada petición/respuesta **in-scope** con cabeceras, cuerpos (hasta 20 KB),
  tiempo, tamaño, estado y cuenta. Incluye visor con filtros (host, método, cuenta, estado y texto
  en URL/cuerpo), detalle con «Copiar como cURL», exportación **HAR 1.2 / JSON**
  (`GET /api/projects/{id}/traffic/export?format=har|json`), vaciado
  (`DELETE /api/projects/{id}/traffic`) y **adjuntar una petición como evidencia** de un hallazgo
  (`POST /api/projects/{id}/traffic/{req}/evidence`). Las contraseñas, cookies, tokens y campos
  sensibles se redactan antes de guardar (`GET /api/projects/{id}/traffic`,
  `GET /api/projects/{id}/traffic/{req}`).
- **Cliente MCP genérico** (`/api/mcp/servers`, `/api/mcp/{name}/tools`, `/api/mcp/{name}/call`):
  conecta cualquier servidor MCP HTTP/SSE (JSON-RPC 2.0) y lista/llama sus herramientas. Se gestiona
  desde **Ajustes → 🧩 Servidores MCP** (añadir, editar, borrar y probar herramientas); los tokens y
  cabeceras no se devuelven a la interfaz y se cifran con la clave si está activa.
- **Notificaciones por webhook** (`/api/settings/notifications`, `/api/notifications/test`):
  eventos `finding_created`, `approval_requested`, `scan_completed` (o `BUGBOUNTY_WEBHOOK_URL`).
  La URL se guarda y prueba desde **Ajustes → 🔔 Notificaciones por webhook**.
- **Noise governor por host** (`backend/app/noise.py`): ritmo mínimo + jitter antes de cada paso y
  backoff exponencial ante 429/503.
- **Evidencia visual incrustada**: sube varias capturas por hallazgo (PNG/JPG/WEBP, máx. 10 MB y
  12 por hallazgo, validadas con Pillow), asígnales pie de foto y paso de reproducción, y el PDF
  las incrusta con pie de figura «Figura N · Paso X · pie». Se guardan en
  `backend/data/screenshots/` y se limpian al borrar el hallazgo o el proyecto.
- **Calculadora CVSS v3.1 integrada** (backend `cvss.py` + frontend `CvssCalc.jsx`): métricas,
  vector editable, puntuación y severidad en vivo. Al guardar un vector válido, el backend
  sincroniza la puntuación y el PDF muestra el desglose completo (ISS, impacto, explotabilidad,
  métricas con pesos y fórmula).
- **Reportes PDF profesionales** (inglés o español): portada con resumen de riesgo, resumen
  ejecutivo con KPIs y distribución de severidades, alcance y metodología (scope in/out, reglas,
  trazabilidad de escaneos y herramientas), índice, detalle por hallazgo con cálculo CVSS,
  pasos con recuadro «Captura requerida», evidencia, capturas incrustadas con pie de figura,
  remediación, referencias y anexos (escala CVSS, alcance, checklist de evidencias).
- **[Guía de uso paso a paso en PDF](docs/Guia-Uso-BugBounty-AI.pdf)** con capturas
  reales de la UI, descargable desde el menú lateral o en `GET /api/user-guide.pdf`. Incluye un
  caso práctico real: *The Hackers Labs — VDP (Secur0)*, cuyo proyecto ya viene preconfigurado en
  la base de datos. Se regenera con `backend/.venv/bin/python backend/scripts/build_user_guide.py`.
- **[Guía para principiantes en PDF](docs/Guia-Profesional-Para-Tontos.pdf)**: guía de 9 páginas
  escrita para alguien que nunca ha usado la herramienta: cómo instalar y configurar Kali Linux,
  cómo crear dos cuentas de navegador, cómo configurar Burp Suite, cómo levantar la app, ejemplos
  claros de comandos con qué esperar encontrar en cada caso, y reglas de oro. Se regenera con
  `backend/.venv/bin/python backend/scripts/build_guide_tontos.py`.
- **📚 Recursos (catálogo de la comunidad)**: sección propia en el menú lateral con un **arsenal de
  415+ herramientas** de bug bounty organizadas por fase y tipo de vulnerabilidad (recon,
  explotación, misc.) y las **87 skills + 17 comandos** de *Claude BugHunter* para Claude Code, todo
  buscable por nombre/descripción/categoría con enlaces al repositorio de cada herramienta. El
  catálogo va embebido (`backend/app/data/resources.json`, servido en `GET /api/resources`) y se
  genera a partir de dos proyectos públicos, debidamente acreditados dentro de la propia pantalla:
  [awesome-bugbounty-tools](https://github.com/vavkamil/awesome-bugbounty-tools) (CC0-1.0) y
  [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) (MIT).
- **22 herramientas soportadas**: subfinder, amass, assetfinder, whatweb, wafw00f, httpx
  (`httpx-toolkit` en Kali), katana, gau, waybackurls, katana+jsluice, nuclei (exposures),
  secretfinder, linkfinder, nmap, nuclei, nikto, ffuf, gobuster, dalfox, arjun, sqlmap, testssl.sh.

## 🎯 Tour guiado por proyecto

Desde la página de cada proyecto puedes iniciar un **tour guiado** que te lleva paso a paso por las
5 secciones de la aplicación:

1. **🎯 Scope** — define el alcance (qué probar y qué excluir).
2. **🤖 Escaneos IA** — lanza reconocimiento solo dentro del scope.
3. **🧭 Metodología** — aplica checklists WSTG y triaje manual (Burp + dos cuentas).
4. **🐞 Vulnerabilidades** — revisa cada hallazgo: ¿merece enviarse y cuánto podría pagar?
5. **📄 Reportes PDF** — genera el reporte y envíalo al programa.

El tour tiene **barra de progreso**, detecta automáticamente qué pasos ya completaste según los
datos del proyecto, te permite marcar pasos como hechos, y ofrece botones para saltar
directamente a la primera hipótesis de Metodología, la primera checklist WSTG o el primer
hallazgo de Vulnerabilidades. Cada sección hace scroll real para que no tengas que buscar dónde
clicar. El progreso se guarda en el navegador (`localStorage`) por proyecto.

## 📸 Capturas

| Scope estricto y probador | Escaneo con IA (modo híbrido) |
|---|---|
| ![Scope](docs/guia-assets/01-dashboard.png) | ![Escaneos](docs/guia-assets/12-scans.png) |
| **Vulnerabilidad con guía y pago P1–P5** | **Ajustes: proveedor de IA y reglas** |
| ![Hallazgo](docs/guia-assets/07-finding-detail-top.png) | ![Ajustes](docs/guia-assets/19-settings-rules.png) |

> Más capturas y un recorrido completo en la [guía de uso en PDF](docs/Guia-Uso-BugBounty-AI.pdf)
> y en la [guía para principiantes](docs/Guia-Profesional-Para-Tontos.pdf).

## 🧭 Metodología profesional (v1.1)

Además del pipeline automático, la app implementa el workflow completo de un hunter profesional:

1. **Fase JS & secretos**: crawling con jsluice, plantillas nuclei de exposición de tokens,
   y análisis del JavaScript del frontend (endpoints ocultos y claves).
2. **Triaje de superficie con IA** (pestaña *Metodología*): tras cada escaneo, la IA convierte lo
   descubierto en **hipótesis de ataque manual** priorizadas (IDOR, auth, takeover, SSRF, secretos,
   race conditions…) con su checklist de comandos exactos. Sin IA configurada funciona un triaje
   heurístico. Una hipótesis confirmada se convierte en hallazgo con un clic.
3. **Checklists OWASP WSTG interactivos** por tipo de activo: login/sesiones (10 pruebas),
   API REST/GraphQL (9), subida de archivos (7), pagos (8), websockets (5) y lógica de negocio (10).
   Cada prueba trae su explicación y comando listo para copiar; el progreso se guarda por proyecto.
4. **Puntuación anti-duplicados**: cada hallazgo recibe un riesgo de duplicado 0-100 (heurística +
   evaluación IA opcional) con consejos para diferenciarlo antes de enviarlo al triage. Visible en
   la tabla de vulnerabilidades y en la selección del reporte PDF.
5. **Decisión de envío y pago orientativo**: antes de gastar tiempo en un reporte, el hallazgo
   muestra si merece la pena enviarlo (con aviso si el activo está fuera de scope o si las reglas
   del programa excluyen ese tipo de fallo), su prioridad P1–P5 y un rango de pago orientativo por
   plataforma; los programas VDP se marcan sin recompensa económica. La reevaluación con IA es
   opcional y las cifras son solo una referencia.

## 📖 Playbooks de vulnerabilidad

Los playbooks (`backend/app/playbooks.py`) son guiones de explotación paso a paso por tipo de
vulnerabilidad. Cada paso incluye:

- **Título** corto con verbo de acción.
- **Detalle** con sub-pasos numerados (clics exactos de Burp, qué escribir, qué resultado esperar).
- **Comando** completo listo para copiar y pegar, con todas las cabeceras necesarias
  (`Authorization`, `Content-Type`, `User-Agent`, `X-Secur0-*`, etc.) y placeholders entre `< >`
  (`<TOKEN_DE_A>`, `<TU-ID>.oastify.com`, `<tu-usuario>`, etc.).
- **¿Qué esperas encontrar?** (`expected`): código HTTP, texto en la respuesta, alert del
  navegador, etc. Si la salida no coincide, el paso descarta el fallo.
- **Captura que debes tomar**: qué ventana, URL, parámetro y respuesta deben verse.

Categorías disponibles (21): `auth`, `auth_reset` (reset de contraseña con Host header injection),
`bfla`, `business_logic`, `cors`, `csrf`, `idor`, `insecure_deserialization`, `jwt`, `lfi`,
`open_redirect`, `race`, `rce`, `secrets`, `sqli`, `ssrf`, `ssti`, `takeover`, `upload`, `xss`, `xxe`.

Ejemplo de comando completo (cabeceras Secur0):
```bash
curl -s -i 'https://heraai.onrender.com/firebase-applet-config.json' \
  -A 'Secur0-<tu-usuario>-BugBountyAI' \
  -H 'X-Secur0-<tu-usuario>: <tu-token>' \
  -H 'X-Secur0-Username: <tu-usuario>' | head -n 30
```

Cada playbook se puede analizar paso a paso pegando la salida real en el cuadro «Analizar salida»
de la interfaz: la app te dice si confirma o descarta el fallo, por qué y qué hacer a continuación.

## 🏗 Arquitectura

```
bugbounty-ai/
├── backend/               # Python 3.10+ · FastAPI
│   ├── app/
│   │   ├── main.py        # App FastAPI + sirve el frontend compilado
│   │   ├── db.py          # SQLite (stdlib, sin servidor de BD)
│   │   ├── scope.py       # Motor de scope (la pieza de seguridad central)
│   │   ├── command_policy.py # Lista cerrada de opciones por herramienta y límites que añade la app
│   │   ├── runner.py      # Ejecuta y para herramientas (con sus procesos hijos)
│   │   ├── scope_parser.py# Extracción de scope desde texto (IA + heurística)
│   │   ├── tools.py       # Registro de herramientas + metodología integrada
│   │   ├── llm.py         # Cliente multi-proveedor (OpenAI/Anthropic/Ollama + CLI Claude/Codex/Gemini) y reglas por plataforma
│   │   ├── agent.py       # Orquestador: plan → ejecutar → pivotar → analizar → guardar
│   │   ├── methodology.py # Checklists WSTG, triaje heurístico, anti-duplicados, pago P1–P5
│   │   ├── playbooks.py   # Guiones de explotación paso a paso por tipo de vulnerabilidad
│   │   ├── cvss.py        # Calculadora CVSS v3.1 con desglose (backend)
│   │   ├── pdf_report.py  # Reportes PDF profesionales con ReportLab
│   │   ├── data/          # resources.json (catálogo de recursos embebido)
│   │   └── routers/       # projects, scans, findings, methodology, settings, reports, resources
│   ├── scripts/
│   │   ├── build_user_guide.py      # Genera docs/Guia-Uso-BugBounty-AI.pdf
│   │   └── build_guide_tontos.py    # Genera docs/Guia-Profesional-Para-Tontos.pdf
│   ├── tests/             # Tests de regresión (unittest, sin red)
│   └── data/              # app.db + reports/*.pdf + screenshots/* (se crea solo)
├── docs/
│   ├── Guia-Uso-BugBounty-AI.pdf              # Guía de uso paso a paso (se sirve en /api/user-guide.pdf)
│   ├── Guia-Profesional-Para-Tontos.pdf       # Guía para principiantes (PDF "para tontos")
│   ├── Ejemplo-Reporte-Example-Corp.pdf       # Muestra del reporte profesional generado
│   └── guia-assets/                           # Capturas reales usadas por la guía y el README
└── frontend/              # React 18 + Vite
    └── src/
        ├── pages/         # Dashboard, Proyecto, Recursos, Ajustes
        └── components/    # ScopeTab, ScansTab, FindingsTab (capturas + CVSS), CvssCalc,
                           # MethodologyTab, ReportsTab, TaskWindow («Te toca a ti»), ui
```

### Guía de uso y ejemplo de reporte

- **[Guía de uso](docs/Guia-Uso-BugBounty-AI.pdf) (PDF, 56 páginas en español)**. También se
  descarga desde el enlace **📘 Guía de uso (PDF)** del menú lateral o en
  `http://localhost:8000/api/user-guide.pdf`. Si cambias la interfaz, vuelve a capturar las
  pantallas en `docs/guia-assets/` y ejecuta
  `backend/.venv/bin/python backend/scripts/build_user_guide.py` (requiere ReportLab y Pillow).
- **[Guía para principiantes](docs/Guia-Profesional-Para-Tontos.pdf) (PDF, 9 páginas)**. Guía
  "para tontos" con cómo instalar Kali, crear dos cuentas, configurar Burp, levantar la app y
  ejemplos de comandos. Se regenera con
  `backend/.venv/bin/python backend/scripts/build_guide_tontos.py`.
- **Ejemplo de reporte profesional**: `docs/Ejemplo-Reporte-Example-Corp.pdf` (11 páginas,
  dos hallazgos demostrativos con CVSS desglosado y capturas incrustadas). Example Corp es un
  programa ficticio: los hallazgos no corresponden a ningún sistema real. El proyecto **The Hackers Labs — VDP (Secur0)** queda
  preconfigurado y limpio en la app.

## 🐧 ¿Kali Linux o Windows?

**Recomendado: Kali Linux** (nativo, VM o WSL2). Razones:

- Trae preinstaladas casi todas las herramientas del registro → el modo automático funciona desde
  el minuto 1 (en Kali el prober HTTP de ProjectDiscovery se llama `httpx-toolkit`; la app lo
  detecta y evita confundirlo con el CLI de Python `httpx`).
- En Windows, muchas herramientas (amass, nuclei, sqlmap…) requieren instalaciones manuales o WSL
  igualmente.

La app en sí es **multiplataforma** (Python + React + SQLite): en Windows funciona perfectamente en
**modo guiado**, y si instalas las herramientas (o ejecutas el backend dentro de WSL2/Kali) también
en modo automático.

## 🚀 Arranque

Requisitos: **Python 3.10+** y **Node.js 18+** (para el frontend). En Kali/Debian:
`sudo apt install nodejs npm` si no tienes Node.

### Linux / Kali / WSL

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173
```

O usa los scripts: `./start.sh` (desarrollo) — en Windows `start.bat`.

`requirements.txt` fija la versión exacta de cada dependencia, así que dos instalaciones con la misma
versión de Python quedan iguales. Para cambiar una dependencia, edita `requirements.in` y regenera la
lista con el comando de su cabecera. Lo mismo vale para el navegador (`requirements-navegador.in`).

### Producción (un solo proceso)

```bash
cd frontend && npm install && npm run build   # genera frontend/dist
cd ../backend && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
# El backend sirve la SPA y la API en http://localhost:8000
```

### Tests del backend

```bash
cd backend
.venv/bin/python -m unittest discover -s tests -v
```

### Tests de la interfaz (e2e)

Comprueban en Chromium que Ajustes oculta las claves de API y avisa si los ajustes están bloqueados,
y el flujo completo con API simulada: verificación de pasos y evidencias, gate de aprobación, HAR,
tráfico adjunto, servidores MCP, webhook y sandbox. Sirven la compilación de `frontend/dist` con
datos ficticios, así que no necesitan la app arrancada ni tocan tu base de datos:

```bash
cd frontend
npm run build
python -m pip install playwright && python -m playwright install chromium
cd ..
python -m unittest discover -s frontend/tests -v
# o solo uno: python frontend/tests/test_workflow_ui.py -v
```

## 🔑 Configuración de la IA

En **Ajustes** elige proveedor y pega tu API key (o configura Ollama). Pulsa «Probar conexión».
Por defecto, las claves se guardan en `backend/data/app.db`. La aplicación usa la clave para
autenticarse ante el proveedor elegido. Evita compartir la base de datos o sus copias.

Para cifrarlas, define `BUGBOUNTY_KEY_FILE` con la ruta de un archivo de clave privado fuera del
repositorio: se cifran los ajustes (incluidas claves de API, servidores MCP y webhook), las
contraseñas de las cuentas de prueba, las evidencias (`finding_evidence` y `findings.evidence`), las
sesiones A/B y cookies capturadas; lo que ya tenías (también en las copias `app.db.copia-*`) se
cifra al arrancar. Los pasos están en
[`SECURITY.md`](SECURITY.md#cifrado-opcional-de-ajustes) y en la sección 4.7 de la guía de uso.

### 🦙 Ollama local con Qwen o cualquier modelo gratuito

Ollama permite usar modelos de lenguaje **gratis y sin API key** en tu propio equipo. El catálogo
completo está en <https://ollama.com/library> (Qwen, Llama, Gemma, Mistral, DeepSeek, etc.).

```bash
# 1) Instalar y arrancar Ollama (Linux / Kali; en Windows/macOS: instalador de https://ollama.com/download)
curl -fsSL https://ollama.com/install.sh | sh
ollama serve                                      # solo si el servicio no está activo
curl http://localhost:11434/api/tags              # comprueba que responde

# 2) Descargar Qwen (elige el tamaño según tu equipo)
ollama pull qwen3.5:4b       # ~3,5 GB · recomendado sin GPU (8-16 GB RAM)
ollama pull qwen3.5:2b       # ~3 GB   · más rápido en portátiles
ollama pull qwen3.5          # latest = 9b (~7 GB) · más calidad, más lento en CPU
ollama list                  # nombre exacto de los modelos instalados

# 3) Cualquier otro modelo gratuito
ollama pull llama3.2:3b
ollama pull gemma3:4b
ollama pull mistral
ollama pull deepseek-r1:7b
ollama pull qwen2.5-coder:7b
```

En **Ajustes → Proveedor de IA**:

1. Elige **Ollama (local)**.
2. **Base URL:** `http://localhost:11434` (sin `/v1`: la app usa `/api/chat`).
3. **Modelo:** el nombre exacto de `ollama list` (p. ej. `qwen3.5:4b`) o pulsa
   **🔍 Detectar modelos instalados** (endpoint `GET /api/settings/ollama/models`) y haz clic en
   uno de los modelos detectados.
4. Pulsa **🔌 Probar conexión**.

La pantalla de Ajustes incluye una ayuda con estos comandos. Si el servicio no está activo, la app
indica cómo arrancarlo con `ollama serve` (si responde «address already in use», ya está en marcha:
no hace falta lanzar otro); si falta el modelo, indica el comando `ollama pull …`. La primera prueba
de conexión puede tardar 20–40 s en CPU mientras Ollama carga el modelo en memoria; después responde
en ~1 s y el modelo permanece cargado 30 minutos (`keep_alive`). Para modelos con razonamiento
(Qwen 3.x, DeepSeek-R1) la app desactiva el modo «thinking» al pedir JSON, de modo que responden
directamente sin gastar el tiempo en el razonamiento interno.
Sin GPU empieza por modelos de 3–4B; los modelos locales son gratis e ilimitados, mientras que los
etiquetados `:cloud` se ejecutan en los servidores de Ollama (requieren `ollama signin`). La guía
PDF (sección 4.2) explica el proceso paso a paso.

## 🧭 Flujo de trabajo

1. **Nuevo proyecto** → nombre del programa y plataforma.
2. **Scope** → pega el texto del programa o carga su `.txt` / CSV de HackerOne / JSON de Burp y
   pulsa «Extraer scope del texto» (IA/heurística), o añade los activos a mano. Revisa in-scope /
   out-of-scope y reglas y la tarjeta
   **⚙️ Configuración que debes revisar** (email/alias, User-Agent, cabeceras, rate limit y cuentas
   de prueba): aplica lo detectado con «💾 Aplicar configuración detectada» o termina de ajustarlo
   en Ajustes. Usa «Probar el scope» para verificar cualquier objetivo antes de lanzar nada.
3. **🧭 Iniciar tour guiado** (opcional) → te lleva por las 5 secciones con barra de progreso,
   marcado de pasos y botones para ir a la primera hipótesis/checklist/hallazgo.
4. **Escaneos IA** → elige fases y lanza. La IA planifica, ejecuta (o te guía), pivota sobre los
   activos descubiertos y analiza los resultados. Si necesita algo de ti, se abre la ventana «Te toca
   a ti» con las instrucciones.
5. **Metodología** → revisa hipótesis de ataque y checklists WSTG; convierte una hipótesis
   confirmada en hallazgo.
6. **Vulnerabilidades** → revisa cada hallazgo, consulta la tarjeta **💰 ¿Merece la
   pena enviarlo?** (recomendación, prioridad P1–P5 y pago orientativo; ojo a VDP sin recompensa y a
   los avisos de fuera de scope), genera su guía paso a paso (cada paso indica qué captura
   tomar), sube las capturas en *Evidencia visual* con su pie de foto y paso, calcula el
   CVSS v3.1 y márcalo «verificado». En cada paso puedes pegar la salida de la terminal y la app te
   dirá si confirma o descarta el fallo.
7. **Reportes PDF** → selecciona hallazgos, idioma (inglés para triage; español si el programa lo
   acepta, como The Hackers Labs / Secur0) y descarga el PDF para enviarlo a la plataforma.

> **Repositorios de código en el scope**: al importar el scope, las URLs de GitHub, GitLab,
> Bitbucket o Codeberg se clasifican como **Otro activo**, con la nota «no autoriza escaneo de
> red». Se trabajan con revisión de código local (clone, `git log`, búsqueda de secretos,
> revisión de CI/labs), nunca escaneando la infraestructura de la plataforma de código.

> La app **no** scrapea HackerOne/Bugcrowd automáticamente: pegas el texto del scope (o sus
> activos) y la IA lo estructura. Así respetas los términos de cada plataforma y revisas siempre
> lo que entra en el proyecto.

## 🔒 Barreras de seguridad integradas

- La app solo escucha en `127.0.0.1` y rechaza las peticiones de otras webs o equipos. No tiene
  contraseña: no la expongas a la red (ver [`SECURITY.md`](SECURITY.md)).
- Las API keys guardadas no se devuelven nunca a la interfaz: solo se muestra un marcador.
- **Cifrado opcional** (`BUGBOUNTY_KEY_FILE`): ajustes, claves de API, tokens de MCP/webhook,
  contraseñas de cuentas de prueba, evidencias (peticiones/respuestas/salidas), sesiones A/B y cookies
  capturadas. Si falta la clave o sus permisos no son seguros, la app bloquea esos datos en vez de
  borrarlos o sobrescribirlos.
- **Sandbox de ejecución** (`sandbox` + `sandbox_mode`): aislamiento con Docker efímero sin
  privilegios o `bwrap`; si está activado y no hay sandbox disponible, falla de forma cerrada y no
  ejecuta nada.
- Solo se ejecutan binarios del registro de herramientas (nada de comandos arbitrarios).
- **Lista cerrada de opciones** por herramienta: si un comando lleva una opción que la app no conoce,
  no se ejecuta solo. Quedan fuera las que leen listas de objetivos, escriben ficheros, usan proxies,
  cargan scripts, extraen datos o abren una shell.
- Justo antes de ejecutar se valida cada objetivo (host, puerto y ruta) y se añaden las cabeceras del
  programa, el límite de velocidad, las exclusiones y el bloqueo de redirecciones. Si una herramienta
  no puede cumplir algo de esto, el paso pasa a ser manual.
- El límite de velocidad es una media: alguna herramienta concentra peticiones en picos breves. En nmap
  se aplica a paquetes (10 por cada petición configurada).
- Sin plantillas de nuclei de denegación de servicio, fuerza bruta o que contacten con terceros.
- Lo que ejecutas tú en tu terminal no lo controla la app.
- Sin shell: los comandos se ejecutan como lista de argumentos (sin pipes ni inyección).
- Timeout duro por comando y límite de salida almacenada.
- Los pasos fuera de scope quedan **bloqueados** y no admiten resultados manuales.
- Los planes están acotados (16 pasos iniciales + 2 rondas de seguimiento de máx. 8 pasos) para
  evitar barridos interminables o ruidosos.
- **Navegador autónomo**: todo su tráfico (incluido HTTPS) pasa por un proxy que valida el scope en
  cada petición y bloquea lo que se salga, también redirecciones y WebSockets. La IA nunca ve las
  contraseñas de las cuentas de prueba, solo ejecuta una lista cerrada de acciones (sin JavaScript
  libre), y toda acción que envíe o modifique algo requiere tu permiso. Las capturas se guardan solo
  para ti y los reportes, no se envían a la IA. Las sesiones están acotadas por número de acciones y
  por tiempo (ajustables).

## 🙏 Créditos y recursos de la comunidad

La sección **📚 Recursos** de la app incorpora, con atribución, dos proyectos abiertos excelentes:

- **[awesome-bugbounty-tools](https://github.com/vavkamil/awesome-bugbounty-tools)** de *vavkamil*
  y colaboradores (licencia **CC0-1.0**): la lista curada de herramientas de bug bounty que
  alimenta el arsenal por fases/categorías.
- **[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)** de *Sachin Sharma*
  (*elementalsouls*, licencia **MIT**): el bundle de skills y comandos de caza para Claude Code,
  cuyo índice de skills/comandos se muestra como referencia de metodología.

Todo el crédito de esos catálogos es de sus autores. Aquí solo se muestran de forma buscable y
enlazada para ayudarte a elegir la herramienta o la técnica adecuada; revisa siempre su licencia y
su código antes de usarlos, y empléalos únicamente contra objetivos autorizados y dentro del scope.

Para actualizar el catálogo embebido, vuelve a clonar ambos repos y regenera
`backend/app/data/resources.json` con el parser usado para crearlo.

## 📄 Licencia

Publicado bajo licencia **MIT** (ver [`LICENSE`](LICENSE)). El software se ofrece «tal cual», sin
garantías. Eres responsable de usarlo únicamente contra objetivos **autorizados** y de cumplir las
reglas de cada programa y la legislación aplicable. Los catálogos de la sección Recursos conservan
las licencias de sus autores (CC0-1.0 y MIT), indicadas más arriba.

---

<p align="center">Hecho para hunters, por un hunter. Hackea con responsabilidad. 🛡</p>
