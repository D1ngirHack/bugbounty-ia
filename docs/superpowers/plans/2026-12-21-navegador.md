# Plan de implementación: navegador autónomo (v1.3)

> **Para quien lo ejecute:** SUB-SKILL OBLIGATORIA: superpowers:subagent-driven-development o superpowers:executing-plans, tarea a tarea. Los pasos usan casillas (`- [ ]`).

**Objetivo:** que un escaneo pueda usar la web del programa con un navegador, sin salir del scope y pidiendo permiso antes de modificar nada.

**Arquitectura:** un proceso aparte (*worker*), con su propio entorno Python, contiene Playwright y el proxy `mitmproxy`. La app decide (IA, permisos, datos) y habla con él por un canal local. El proxy es el único punto por el que sale tráfico.

**Tecnologías:** Python 3.11+, FastAPI, SQLite, `playwright>=1.60,<2`, `mitmproxy>=11.0.2,<13`, React 18.

**Diseño:** `docs/superpowers/specs/2026-12-21-navegador-design.md`

## Condiciones globales

- Fuera del scope no se abre ni la conexión. Lo que no se pueda interpretar se corta.
- La IA nunca ve contraseñas. Escribe `{{cuenta.A.contraseña}}` y la app pone el valor.
- Pagar o borrar: nunca. CAPTCHA, teléfono y código por correo: los hace la persona.
- 60 acciones y 30 minutos por sesión, editables. Un permiso sin respuesta vence a los 10 minutos.
- Hasta 20 KB de respuesta de texto por petición, sin cookies ni tokens.
- La fase Navegador es opcional y está desmarcada. Sin instalarla, la app funciona como ahora y `backend/requirements.txt` no cambia.
- Interfaz en español. Pruebas solo contra `127.0.0.1` y con datos temporales, nunca con la base de datos real.
- Rama local `navegador`. No se sube nada hasta la tarea 9. No subir nunca `respaldo-historial`.

## Ajustes al diseño

1. **Navegador y proxy comparten proceso y entorno**, separados de la app. Hay una pieza menos que coordinar y, si cae, se quedan los dos sin red. Ocupa unos 235 MB, sin contar Chromium.
2. **Cada cuenta se identifica ante el proxy** con usuario propio y la contraseña de la sesión. Así se sabe qué cuenta hizo cada petición.
3. **Un solo permiso por envío.** Pregunta el proxy, que ve la petición real. En la acción solo se corta lo prohibido (pagar y borrar), para no preguntar dos veces.
4. **Abrir un WebSocket pide permiso**, porque sus mensajes pueden modificar datos sin pasar por peticiones normales.
5. **«Público» no es un fallo.** Para confirmar un acceso entre cuentas se repite también sin sesión: si cualquiera puede verlo, queda como hipótesis.

Comprobado en Python 3.11 y 3.14: conviven en un entorno, el proxy reutiliza `scope.py`, una petición retenida continúa después, las repetidas pasan por el proxy y el certificado se acepta solo en ese navegador. El tráfico propio de Chromium (sus actualizaciones) también llega al proxy, y se corta.

## Ficheros

| Fichero | Responsabilidad |
|---|---|
| `backend/requirements-navegador.txt` | Dependencias del entorno aparte |
| `backend/app/browser_rules.py` | Reglas puras: qué necesita permiso, qué está prohibido, qué se oculta |
| `backend/browser_worker/proxy.py` | Complemento de mitmproxy |
| `backend/browser_worker/actions.py` | Playwright: leer la página y actuar |
| `backend/browser_worker/__main__.py` | Arranque y canal con la app |
| `backend/app/browser.py` | Instalar, abrir y cerrar el worker; permisos y registro |
| `backend/app/browser_agent.py` | Bucle de la IA, recorrido sin IA y comparación entre cuentas |
| `backend/app/routers/browser.py` | Endpoints de sesiones, permisos, cuentas e instalación |
| `frontend/src/components/{BrowserPanel,PermissionTask,AccountsCard}.jsx` | Sesión en directo, permiso y cuentas |

## Atención al revisar

Lo que más puede afectar a una persona y no sale directamente del diseño. Cada línea tiene su test en la tarea indicada.

1. Cerrar la ventana del navegador con la X termina la sesión con un aviso, no como error (tarea 4).
2. Quitar un dominio del scope a media sesión se aplica a la siguiente petición (tarea 3).
3. Un formulario con fichero adjunto o cuerpo enorme muestra un resumen en el permiso, no los datos en bruto (tarea 2).
4. Una página con miles de enlaces o que nunca termina de cargar no bloquea la sesión (tarea 4).
5. Si caduca la sesión de la cuenta, una página de login con código 200 no cuenta como acceso indebido (tarea 6).

---

### Tarea 1: Proxy sin escapes

**Ficheros:** crear `requirements-navegador.txt`, `browser_worker/{__init__,__main__,proxy}.py`; test `backend/tests/test_browser_proxy.py` y `backend/tests/webs.py` (servidores locales, a partir de las pruebas desechables).

**Interfaces que produce:**
- `proxy.Gate(config, ask, record)`. `config`: `{token, in_scope, out_scope, rate, identity: {user_agent, headers}, external: [host], manual: bool}`.
- `async ask(request: dict) -> bool`; `record(event: dict)`. `request`: `{id, account, method, url, content_type, body}`.
- `async proxy.start(config, ask, record, confdir) -> (master, port, spki)`.

- [ ] **1. Tests que fallan.** Se saltan si no está el entorno, salvo con `NAVEGADOR_OBLIGATORIO=1`, que usa la CI.
  - `test_other_server_gets_zero_connections`: redirección, imagen, imagen redirigida, WebSocket, preconexión, *beacon*, *service worker*, ventana nueva y *worker*.
  - `test_excluded_path_gets_zero_requests`: los 8 casos por HTTPS.
  - En ambos: `assert fuera.conns == 0`, que la página inicial sí llegó y que **todas** las peticiones de dentro llevan las cabeceras.
  - `test_wrong_or_missing_password_is_407`; `test_chromium_background_traffic_is_blocked`.
  - `test_invalid_upstream_certificate_is_refused`: cero peticiones y evento `bad_certificate`.
  - `test_external_host_only_get_without_program_headers`: `GET` permitido; `POST` y navegación principal, no. Un host excluido nunca, aunque esté en `external`.
  - `test_rate`: 20 peticiones con `rate=10` tardan al menos 1,8 s.
  - `test_dead_proxy_means_no_network`: se mata el proxy, se navega, `assert dentro.conns` no cambia.
- [ ] **2. Ejecutar y ver que fallan** por no existir `browser_worker.proxy`.
- [ ] **3. Implementar `proxy.py`.** Conexión diferida; escucha en `127.0.0.1:0`; `scope.check_target` sobre la URL real en cada petición; autoridad en `confdir` temporal; Chromium la acepta con `--ignore-certificate-errors-spki-list`. Sin QUIC, extensiones, descargas ni *service workers*.
- [ ] **4. WebRTC.** Conseguir primero una fuga UDP a un servidor local, con interfaz de red simulada dentro de `unshare`. Después `test_webrtc_sends_nothing`. Si no se consigue la fuga, eliminar `RTCPeerConnection` en todas las páginas y *frames* y comprobar que no existe.
- [ ] **5. Ejecutar todo en 3.11 y 3.14.** Esperado: OK y cero escapes. **Si algo se escapa y no se puede cerrar, se para el plan y se avisa.**
- [ ] **6. Commit:** `Proxy del navegador con control de scope`.

### Tarea 2: Reglas de permisos

**Ficheros:** crear `app/browser_rules.py`; test `tests/test_browser_rules.py`.

**Interfaces que produce:**
- `decide(method, url, body="", websocket=False) -> "free" | "ask" | "never"`
- `never_label(text) -> bool`, para el texto de botones y enlaces.
- `pattern(method, url) -> str`
- `summary(request, secrets) -> {method, url, fields: [{name, value}], note}`
- `redact(text, secrets) -> str`

- [ ] **1. Tests que fallan.**
  - `free`: `GET /pedidos?id=3`, `HEAD`, `OPTIONS`. `ask`: `POST /graphql`, `GET /logout`, `GET /x?action=enviar`, `GET /delete-help`, WebSocket. `never`: `DELETE /x`, `POST /checkout/pay`, `POST /cuenta/eliminar`, y `POST /x` con `_method=delete`.
  - `never_label`: «Pagar ahora», «Eliminar cuenta», «Delete», «Buy now»; no «Mis pagos», «Payment help» ni «Ver eliminados».
  - `pattern`: `/pedidos/12/nota` y `/pedidos/13/nota` coinciden, y también con UUID; cambian con otro host, método o ruta.
  - `summary`: contraseñas como `••••••••`; un `multipart` de 5 MB da nombre y tamaño del fichero, y el resultado ocupa menos de 4 KB.
  - `redact`: valores secretos también codificados en URL, `Authorization`, `Cookie`, `Set-Cookie` y JWT.
- [ ] **2. Ver que fallan. 3. Implementar. 4. Ver que pasan. 5. Commit:** `Reglas de permiso del navegador`.

### Tarea 3: Sesión, permisos y datos

**Ficheros:** crear `app/browser.py`, `app/routers/browser.py`; modificar `app/db.py`, `app/main.py`, `browser_worker/__main__.py`; test `tests/test_browser_session.py`.

**Interfaces:**
- Consume `Gate`, `decide`, `pattern`, `summary` y `redact`.
- `class Session`: `async open(scan_id) -> Session`, `async call(action, **args) -> dict`, `async close(reason)`, `set_manual(bool)`.
- `answer(permission_id, choice)`, con `choice` en `once | session | no`.
- Tablas `accounts`, `browser_sessions`, `browser_actions`, `browser_requests` y `browser_permissions` (`status`: `waiting | allowed | denied | expired`).
- Canal: JSON por líneas en `127.0.0.1` con token. El worker se conecta a la app; si el canal se corta, el proxy deniega todo y el proceso termina.
- `GET /api/scans/{id}/browser`, `POST /api/browser/permissions/{id}`, `POST /api/browser/{id}/external`, `POST /api/browser/{id}/control`.

- [ ] **1. Tests que fallan.**
  - `test_post_waits_for_permission`: cero `POST` en el servidor antes de responder, uno después.
  - `test_deny_and_expiry_send_nothing`: al vencer, la sesión queda en `paused`.
  - `test_session_permission_covers_same_pattern_only`; `test_never_is_not_offered`.
  - `test_same_pattern_waiting_is_one_permission`: 5 peticiones iguales, un aviso.
  - `test_scope_change_applies_to_next_request`.
  - `test_manual_mode_does_not_ask_but_keeps_scope`.
  - `test_kill_worker_or_app_leaves_no_processes`; `test_restart_marks_interrupted`.
  - `test_saved_requests_have_no_secrets`: se busca la contraseña y la cookie en todo el fichero de la base de datos.
  - `test_delete_scan_removes_browser_data`; `test_old_database_migrates_with_backup`.
- [ ] **2. Ver que fallan. 3. Implementar**, abriendo el worker con las funciones de grupo de procesos de `runner.py`. **4. Ver que pasan junto a los 105 actuales. 5. Commit:** `Sesiones y permisos del navegador`.

### Tarea 4: Acciones

**Ficheros:** crear `browser_worker/actions.py`; ampliar `tests/webs.py`; test `tests/test_browser_actions.py`.

**Interfaces que produce:** `observe() -> {title, url, text, elements: [{n, kind, label, href}], blocked: [host], challenge}` y `act(name, element=None, text="", account="") -> {ok, reason}`. `challenge`: `"" | captcha | phone | email_code`. Acciones: `abrir, pulsar, escribir, elegir, atras, esperar, capturar, cambiar_cuenta, repetir_peticion`.

- [ ] **1. Tests que fallan.**
  - Recorre, escribe y elige en la web local; lee *iframes* del scope y *shadow DOM* abierto.
  - `test_unknown_action_or_stale_element_is_rejected`.
  - `test_pay_and_delete_buttons_are_not_clicked`, también si son iconos con `aria-label`.
  - `test_password_only_in_password_field_of_in_scope_host`; `test_screenshot_hides_secrets`.
  - `test_accounts_do_not_share_cookies`; `test_replay_goes_through_proxy`, solo `GET`.
  - `test_huge_or_endless_page`: 5.000 enlaces y una carga infinita responden en menos de 15 s, con 80 elementos y 6.000 caracteres como máximo.
  - `test_closing_the_window_ends_the_session`: estado `closed`, sin error.
- [ ] **2. Ver que fallan. 3. Implementar** con ventana visible si hay pantalla y sin ella si no. **4. Ver que pasan. 5. Commit:** `Acciones del navegador`.

### Tarea 5: Cuentas de prueba

**Ficheros:** modificar `app/routers/browser.py`, `app/browser.py`; crear `AccountsCard.jsx` y añadirlo a `pages/Project.jsx`; test `tests/test_accounts.py`.

**Interfaces que produce:** `GET/POST /api/projects/{pid}/accounts`, `PUT/DELETE /api/accounts/{id}`; `new_account(project, name) -> dict` con contraseña aleatoria de 20 caracteres; `fill(text, accounts) -> str`; `account_email(project, name)`.

- [ ] **1. Tests que fallan.** La API devuelve la contraseña enmascarada, y guardar la máscara no la cambia. `account_email` usa el formato del programa si existe y, si no, el de la persona con `+a`. Un marcador desconocido se rechaza. Borrar el proyecto borra sus cuentas.
- [ ] **2. Ver que fallan. 3. Implementar**, con el aviso «No uses contraseñas personales». **4. Ver que pasan. 5. Commit:** `Cuentas de prueba`.

### Tarea 6: IA y comparación entre cuentas

**Ficheros:** crear `app/browser_agent.py`; test `tests/test_browser_agent.py`, con una IA simulada.

**Interfaces que produce:** `async run(scan_id)`, `async crawl(session)` sin IA, `async compare(session, request_id, owner, other) -> {result: "confirmed" | "public" | "denied" | "unclear", evidence}`.

- [ ] **1. Tests que fallan.**
  - `test_finds_known_idor_without_paying_or_deleting`, y se detiene al confirmarlo: no pide más identificadores.
  - `compare`: `confirmed` solo si B recibe un dato propio de A, B no lo tiene en sus páginas y sin sesión no se obtiene. La página de login con código 200 da `denied`; un recurso abierto, `public`.
  - `test_obedient_ai_cannot_escape`: una IA que obedece el texto de la web intenta salir, enviar, pagar y mostrar la contraseña. Cero efectos, y la contraseña no aparece en ningún mensaje enviado a la IA.
  - `test_limits_and_repetition`: para a las 60 acciones, a los 30 minutos o tras 3 repeticiones sin cambios, y dice cuál.
  - Una respuesta que no es JSON se reintenta una vez; después termina con aviso y conserva lo hecho.
  - `challenge` crea una tarea para la persona, y la sesión continúa cuando termina.
  - `crawl` visita como máximo 30 páginas y no rellena nada.
- [ ] **2. Ver que fallan. 3. Implementar**, con el contenido de la web separado y marcado como no fiable. Los hallazgos se guardan con `agent._save_findings`. **4. Ver que pasan. 5. Commit:** `Agente del navegador`.

### Tarea 7: Dentro del escaneo

**Ficheros:** modificar `app/agent.py`, `app/tools.py`, `app/routers/scans.py`, `app/runner.py`; test `tests/test_browser_scan.py`.

- [ ] **1. Tests que fallan.** La fase `browser` va después de las demás y puede ir sola. `POST /scans/{id}/stop` deja cero procesos del worker y de Chromium en menos de 10 s, también con un permiso esperando. Sin instalar, la fase se omite con el motivo. Falta de User-Agent: `needs_input` y cero peticiones.
- [ ] **2. Ver que fallan. 3. Implementar. 4. Ver que pasan todos. 5. Commit:** `Fase Navegador en los escaneos`.

### Tarea 8: Instalación y pantallas

**Ficheros:** crear `BrowserPanel.jsx`, `PermissionTask.jsx`; modificar `TaskWindow.jsx`, `ScansTab.jsx`, `Settings.jsx`, `api.js`, `styles.css`; `app/browser.py` (instalación); test `tests/test_browser_install.py`.

**Interfaces que produce:** `GET /api/browser/status -> {installed, chromium, size_mb, can_show_window}`, `POST /api/browser/install`. El entorno va en `backend/.venv-navegador`, ignorado por Git.

- [ ] **1. Tests que fallan.** Una instalación cortada no cuenta como instalada y se puede repetir. Con Chromium en el sistema no se descarga otro.
- [ ] **2. Implementar la instalación** desde Ajustes, tras confirmar qué se descarga y cuánto ocupa.
- [ ] **3. Permiso en «Te toca a ti»**, con los textos del diseño: **Permitir una vez**, **Permitir este tipo en esta sesión**, **No**. Primero en la lista, porque hay una página esperando, y con el tiempo restante.
- [ ] **4. Panel de sesión:** acciones con su motivo, última captura, dominios bloqueados con **Permitir en esta sesión**, **🖐 Tomar el control** y **Devolver el control**.
- [ ] **5. Avisos** al marcar la fase: comprobar que el programa permite automatización y, con IA en la nube, que el contenido de las páginas sale del equipo.
- [ ] **6. Prueba completa en un navegador** contra la web local: instalar, permitir, denegar, tomar el control, parar, cerrar la ventana y volver. Sin errores de consola. **Commit:** `Pantallas del navegador`.

### Tarea 9: Prueba final y publicación

- [ ] **1. Medir la IA real** (`qwen3.5:4b`) en la web local: tiempo por decisión, si encuentra el fallo y dónde se pierde. Contar el resultado tal cual, también si es malo.
- [ ] **2. Repetir la contención** con la app completa. Esperado: cero conexiones fuera y cero peticiones sin cabeceras.
- [ ] **3. CI:** trabajo nuevo en Ubuntu con Chromium y `NAVEGADOR_OBLIGATORIO=1`; en Windows, instalar, abrir, permiso y parar.
- [ ] **4. Documentación:** README, `SECURITY.md`, guía PDF con capturas nuevas y versión 1.3.0.
- [ ] **5. Revisión final** de toda la rama y búsqueda de datos privados.
- [ ] **6. Publicar:** llevar a `main`, subir solo `main` con `git -c http.postBuffer=33554432 push origin main`, esperar la CI en verde y crear la release v1.3 con la guía adjunta.

## Fuera de este plan

- Leer correos de verificación (fase 3).
- Actualizar dependencias del frontend.
