# Política de seguridad

## Versiones con soporte

Solo recibe correcciones de seguridad la última versión de la rama `main`.

## Cómo informar de una vulnerabilidad

**No abras un issue público.** Usa el canal privado de GitHub:

1. Entra en la pestaña **Security** del repositorio.
2. Pulsa **Report a vulnerability**
   ([enlace directo](https://github.com/D1ngirHack/bugbounty-ia/security/advisories/new)).
3. Incluye, si puedes: versión o commit, sistema operativo, pasos para reproducirlo, impacto y una
   prueba de concepto inofensiva.

No incluyas claves reales ni datos de terceros. Es un proyecto personal, así que no hay plazos de
respuesta garantizados ni recompensa económica. Te pedimos que no publiques los detalles hasta que
haya una corrección disponible.

## Qué entra en esta política

Fallos en el código de este repositorio. Por ejemplo:

- Saltarse el motor de scope o ejecutar comandos no previstos.
- Leer o modificar datos, claves o archivos sin autorización.
- Inyección de contenido en la interfaz o en los reportes PDF.

No entran los fallos de herramientas externas (nuclei, nmap, Ollama, los CLI de IA...), que deben
comunicarse a sus responsables, ni las vulnerabilidades que encuentres **usando** la aplicación en
programas de terceros: esas se envían a cada programa.

## Uso seguro

BugBounty AI es una herramienta **local y para una sola persona**. No tiene usuarios ni contraseña, y
puede ejecutar programas en tu equipo.

- El código anterior a la release v1.2 aceptaba peticiones de
  otros equipos de la red y de otras webs, que podían leer las claves y ejecutar programas.
- Usa la release v1.3.0 o posterior. En las anteriores, algunos comandos podían saltarse el scope: por
  ejemplo, con objetivos escritos como `--target=...`, rangos mayores que el autorizado u opciones que
  leen objetivos de un fichero. Si no puedes actualizar, desactiva «Ejecutar automáticamente las
  herramientas instaladas» en Ajustes.
- La app solo escucha en `127.0.0.1` y rechaza las peticiones de otras webs. No cambies `--host` ni la
  publiques con un proxy o un túnel.
- Ciérrala cuando no la uses.
- Por defecto, las claves de API se guardan sin cifrar en `backend/data/app.db` y en sus copias
  `app.db.copia-*`. Si configuras `BUGBOUNTY_DATA`, usa una carpeta privada fuera del repositorio.
  Los permisos de las carpetas existentes se mantienen. Revisa quién tiene acceso a ellas.
- No compartas la base de datos, sus copias, los archivos de configuración privados ni las
  evidencias. Las reglas de `.gitignore` no afectan a archivos que Git ya esté siguiendo.
- Con un proveedor de IA en la nube, los datos que analices se envían a ese proveedor. Usa Ollama con
  un modelo local si no deben salir de tu equipo. Esto incluye el **navegador autónomo** (v1.3): con
  una IA en la nube, el contenido de las páginas que recorre sale de tu equipo.
- El **navegador autónomo** es opcional y se instala aparte. Todo su tráfico pasa por un proxy que
  valida el scope en cada petición (también en HTTPS); aun así, úsalo solo en programas que permitan
  automatización. Sin `BUGBOUNTY_KEY_FILE`, las contraseñas de las cuentas de prueba se guardan sin
  cifrar junto a las claves: **no uses contraseñas personales** y crea cuentas dedicadas. Pide permiso antes de enviar o modificar datos,
  pero una web puede cambiar datos con un simple enlace que no lo aparente; revisa lo que hace en la
  ventana visible y usa **⏹ Parar** si algo no te encaja.
- El **grabador de tráfico** del navegador guarda en `app.db` las cabeceras y los cuerpos (hasta
  20 KB) de cada intercambio in-scope, con contraseñas, cookies, `Authorization` y campos sensibles
  (`password=`, `token=`…) enmascarados antes de escribir. Aun así puede haber datos privados de la
  web: trata la base de datos como confidencial. Las cookies de sesión capturadas para las cuentas
  A/B se guardan en `browser_cookies` y `project_sessions` para que el auto-probe pueda cruzar
  accesos; no compartas esas tablas ni los HAR/JSON exportados. Con `BUGBOUNTY_KEY_FILE` esas
  cookies y sesiones se cifran.
- **Sandbox de ejecución** (`sandbox` y `sandbox_mode` en Ajustes, o `BUGBOUNTY_SANDBOX=1`):
  - En modo **Docker** cada herramienta, `curl` y los comandos de solo lectura del verificador se
    ejecutan en un contenedor efímero con la imagen `bugbounty-ai-tools` (`backend/sandbox/Dockerfile`),
    sin privilegios (`--cap-drop ALL`, `--security-opt no-new-privileges`), con la raíz de solo
    lectura, `--tmpfs /tmp`, límites de CPU/memoria/PIDs y solo la carpeta de trabajo de la tarea
    montada en `/work`. El contenedor se elimina al terminar, al cancelar o al agotar el tiempo.
  - En modo **bubblewrap** se ejecuta con `bwrap` (raíz de solo lectura, solo la carpeta de trabajo
    escribible).
  - El modo `auto` prefiere Docker (si el demonio funciona y la imagen existe) y cae a `bwrap`. Si
    pides `docker` o `bwrap` explícitamente y no está disponible, **no hay alternativa**: el
    comando no se ejecuta y el paso queda en manual/inconcluso con el motivo. Nunca se ejecuta sin
    aislar cuando la sandbox está activada.
  - La imagen incluye herramientas de reconocimiento y plantillas de Nuclei/Seclists. Constrúyela
    desde **Ajustes → 🧱 Sandbox** (`POST /api/sandbox/build`) o con
    `docker build -t bugbounty-ai-tools backend/sandbox`. Docker es un límite de aislamiento
    adicional, no una garantía absoluta: mantén el demonio actualizado y no ejecutes la app como
    root si puedes evitarlo.

## Cifrado opcional de ajustes

La variable de entorno `BUGBOUNTY_KEY_FILE` indica la ruta de un archivo privado que contiene
una clave [Fernet](https://cryptography.io/en/latest/fernet/). Con esa clave se cifran:

- Todos los **ajustes** guardados, incluidas las claves de API, los **servidores MCP** (URL, token y
  cabeceras) y la **URL del webhook** de notificaciones.
- Las **contraseñas de las cuentas de prueba**.
- Las **evidencias**: la bitácora `finding_evidence` (URL, petición, respuesta y salida) y el campo
  `findings.evidence`.
- Las **sesiones y cookies** del navegador autónomo: `project_sessions` (cookies y cabeceras A/B) y
  `browser_cookies.cookies`.

El cifrado y descifrado es transparente al leer y escribir desde la aplicación; en el archivo SQLite
solo queda el texto cifrado (`fernet:...`). Al arrancar con la clave, la aplicación cifra también lo
que ya tenías guardado sin cifrar, en `app.db` y en sus copias `app.db.copia-*`, y reescribe esos
archivos para que no queden restos legibles dentro de ellos. Los correos y nombres de las cuentas,
las hipótesis, los metadatos de proyectos y el resto de la base de datos quedan fuera de este
cifrado.

1. Crea una clave nueva solo para la primera configuración. Guárdala fuera del repositorio y
   de la carpeta de datos. Conserva una copia protegida por separado. Sin la clave original
   no podrás recuperar los ajustes cifrados.
2. Indica la ruta absoluta mediante `BUGBOUNTY_KEY_FILE` cada vez que arranques la aplicación.
   En Linux y macOS el archivo debe tener permisos exclusivos del propietario. En Windows
   restringe el acceso al archivo desde las propiedades de seguridad.
3. Arranca la aplicación con la variable definida: los ajustes, las contraseñas, las evidencias, las
   sesiones/cookies y las copias de la carpeta de datos se cifran solos. Las copias que hayas sacado tú fuera de esa carpeta no se
   tocan, y el disco puede conservar bloques antiguos (sobre todo en SSD): si eso te preocupa,
   cambia también las claves de API y las contraseñas de prueba.
4. Si aparece «Ajustes bloqueados», restaura el archivo de clave original y comprueba sus
   permisos. Mientras tanto puedes ver la lista de cuentas de prueba, pero el navegador no puede
   usar sus contraseñas. Si cambias la variable de entorno, reinicia la aplicación antes de reintentar.

Ejemplo para Linux y macOS desde la raíz del proyecto con las dependencias instaladas.
El script crea el archivo una sola vez y se detiene si ya existe.

```sh
export BUGBOUNTY_KEY_FILE="$HOME/.config/bugbounty-ai/settings.fernet"
backend/.venv/bin/python - <<'PY'
import os
from pathlib import Path
from cryptography.fernet import Fernet

path = Path(os.environ["BUGBOUNTY_KEY_FILE"])
path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
    file.write(Fernet.generate_key())
PY
```

En las siguientes sesiones basta con volver a definir la variable de entorno. Este mecanismo
protege los ajustes al copiar el archivo de base de datos sin la clave. Un proceso que pueda
leer ambos archivos también puede descifrar los ajustes.
