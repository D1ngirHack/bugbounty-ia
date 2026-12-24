# Historial de cambios

## Sin publicar

- **Importación real de programas de HackerOne y Burp**: el importador de Scope admite ahora
  archivos `.txt`, el **CSV de scope de HackerOne** y el **JSON de scope de Burp** mediante
  «📎 Cargar archivo» (también se pueden pegar en el cuadro). El CSV usa
  `eligible_for_submission` para separar in/out y conserva las instrucciones; el JSON interpreta
  `target.scope.include/exclude` y las regex habituales de host, omitiendo con aviso las rutas o
  regex complejas que no se puedan convertir con seguridad. En texto de HackerOne se respetan las
  filas `Ineligible` y los entornos con menor recompensa no se confunden con exclusiones.
- **Requisitos tipo HackerOne mejor detectados**: `<username>@wearehackerone.com` se normaliza a
  `[username]@wearehackerone.com`; «User-Agent: `[..]` (h1)» / «append the string (h1)…» se guarda
  como `[user-agent] (h1)`, que la app convierte en `BugBountyAI (h1)` al ejecutar herramientas,
  en vez de confundirlo con la palabra `HTTP` de la explicación. Corregido además el caso de una
  misma línea que menciona «User-Agent» de forma explicativa y luego el literal: el extractor
  devuelve ahora `[user-agent] (h1)` y no la propia palabra `User-Agent` (`test_scope_requirements.py`).

- **Checklist de configuración al importar el scope**: al pegar el texto completo del programa, la
  app extrae los requisitos de participación (email/alias, User-Agent, cabeceras HTTP obligatorias,
  rate limit y cuentas de prueba) —primero con expresiones regulares y, si hay IA, completando lo
  que falte— y muestra la tarjeta «Configuración que debes revisar» con el valor pedido frente al
  actual (apodo, correo de pruebas, reglas de la plataforma y rate limit del proyecto). Los estados
  son Configurado, Falta configurar, Aviso o Nota; enlaza a Ajustes y el botón «Aplicar
  configuración detectada» guarda email, User-Agent y cabeceras en `platform_rules[proyecto.plataforma]`
  y actualiza `rate_limit` del proyecto. El parser también detecta la plataforma mencionada en el
  texto para avisar si no coincide con la del proyecto. Endpoints nuevos:
  `GET /api/projects/{id}/requirements` y `POST /api/projects/{id}/requirements/apply` (con
  validación estricta de email, User-Agent sin saltos de línea, cabeceras `Nombre: valor` y rate
  limit 1–500); `/api/projects/scope/parse` devuelve además `participation`, `platform` y `checklist`.
  Ajustes permite editar las reglas de la plataforma `otro`.
- **Cifrado ampliado de datos sensibles** (`BUGBOUNTY_KEY_FILE`): además de los ajustes y las
  contraseñas de cuentas de prueba, se cifran la bitácora de evidencias (`finding_evidence`),
  `findings.evidence`, las sesiones A/B y cookies del navegador (`project_sessions`,
  `browser_cookies`) y todos los valores de configuración (servidores MCP y webhook incluidos),
  de forma transparente al guardar/consultar. Lo existente se cifra al arrancar, también en las
  copias `app.db.copia-*`.
- **Sandbox Docker y selector de modo** (`sandbox_mode`: `auto` | `docker` | `bwrap`): imagen
  `bugbounty-ai-tools` (`backend/sandbox/Dockerfile`), ejecución en contenedor efímero sin
  privilegios con límites de CPU/memoria/PIDs, raíz de solo lectura y solo la carpeta de trabajo
  montada; `curl` y los comandos de solo lectura del verificador también pasan por la sandbox.
  Si está activada y no hay Docker/bubblewrap disponibles, falla de forma cerrada (nunca ejecuta
  sin aislar). Nuevos endpoints `GET /api/sandbox/status` y `POST /api/sandbox/build`.
- **UI de Ajustes para integraciones**: gestión de servidores MCP (añadir/editar/borrar, cabeceras
  y prueba de herramientas), webhook de notificaciones (guardar y enviar prueba) y tarjeta de
  sandbox (estado de Docker/imagen/bwrap, toggle, modo y botón para construir la imagen).
- **Tests e2e Playwright** de los flujos de proyecto y Ajustes (`frontend/tests/test_workflow_ui.py`):
  verificación de pasos y evidencias, gate de aprobación humana, export/import HAR, adjuntar
  tráfico a un hallazgo, MCP, webhook y sandbox, con API simulada.
- El bloque de verificación/retest/análisis del hallazgo queda visible sin necesidad de pegar antes
  una salida.

- Grabador de tráfico del navegador autónomo (pestaña «🌐 Tráfico»): el proxy MITM guarda
  cabeceras, cuerpos de petición y respuesta, tiempos y errores de cada intercambio in-scope;
  visor con filtros, detalle con copia como cURL, exportación HAR 1.2 / JSON y botón para
  adjuntar una petición como evidencia de un hallazgo. Contraseñas, cookies, tokens y campos
  sensibles (`password`, `token`…) se enmascaran antes de guardar. Endpoints
  `/api/projects/{id}/traffic` (+ `/{req}`, `/export`, `/evidence`).
- `SECURITY.md` documenta qué guarda el grabador de tráfico y cómo tratar esas tablas y exportaciones.
- Se puede cifrar la configuración, incluidas las claves de API, mediante un archivo de clave
  externo. Consulta el [alcance y la activación del cifrado](SECURITY.md#cifrado-opcional-de-ajustes).
- Ajustes muestra un aviso cuando la configuración está bloqueada. Las pruebas de interfaz
  verifican el enmascaramiento de claves y el reintento con una API simulada.
- La navegación se adapta a pantallas estrechas para que los avisos se lean sin desplazamiento lateral.
- Las pruebas esperan a que termine el cierre antes de liberar SQLite y cierran los sockets TLS
  del servidor de prueba incluso cuando falla el controlador.

- Las copias de SQLite se conservan por separado aunque se creen en el mismo segundo.
  En sistemas POSIX, las nuevas carpetas internas de datos, informes y capturas se crean
  con permisos de acceso solo para su propietario. Las carpetas existentes conservan sus permisos.
- La validación de nombres de cuenta rechaza nombres inválidos y duplicados dentro del mismo
  proyecto. La consulta de duplicados evita cargar las contraseñas.
- Git ignora por defecto archivos de entorno privados, el entorno virtual del navegador
  y bases de datos locales con sus copias y archivos auxiliares.
- El README explica qué datos recibe un proveedor de IA en la nube y cómo se almacenan las claves.
- La versión declarada del paquete del frontend coincide con la de la aplicación.
- Se corrigieron los entornos de pruebas de Linux y Windows en `1f89ebc`.
- La guía de uso explica el cifrado opcional de ajustes (sección 4.7) y el README cómo ejecutar el test de interfaz.
- Un test del navegador espera a que la sesión registre su estado final, que se escribe al terminar el cierre.

- Con `BUGBOUNTY_KEY_FILE` también se cifran las contraseñas de las cuentas de prueba (las antiguas,
  al arrancar). Si falta la clave, la lista de cuentas se sigue viendo y la fase Navegador avisa
  en vez de quedarse a medias.
- Al arrancar con la clave, también se cifran los ajustes y contraseñas antiguos de las copias
  `app.db.copia-*`, y los archivos se reescriben para no dejar restos legibles (`secure_delete` y
  `VACUUM`). Un valor guardado sin clave que empiece por `fernet:` ya no se confunde con uno cifrado.
- `requirements.txt` y `requirements-navegador.txt` fijan versiones exactas para Python 3.10-3.14;
  los rangos están en los archivos `.in`. Los tests ya no muestran el aviso de obsolescencia de
  Starlette (en Python 3.11 o posterior). CI prueba el backend con Python 3.10, 3.11 y 3.14, y el
  navegador en su propio entorno, como lo instala la app.
- Permitir una web externa funciona también si se escribe como URL o con el puerto por defecto
  (por ejemplo `cdn.ejemplo.com:443`).
- Una acción del navegador que espera tu permiso ya no se da por fallida a los 90 segundos.

## v1.3.0 · 21 de diciembre de 2026

- Se publicó la versión con navegador opcional y la guía de uso actualizada.

## v1.2.1 · 21 de diciembre de 2026

- Se corrigió la espera al finalizar procesos con salidas abiertas en versiones de Python anteriores a 3.13.

## v1.2 · 21 de diciembre de 2026

- Se limitó el acceso a la aplicación al equipo local y se ocultaron las claves de API en la interfaz.
