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
- Las claves de API se guardan sin cifrar en `backend/data/app.db` y en sus copias
  `app.db.copia-*`. En Linux y macOS solo las puede leer tu usuario. No las compartas. Está excluida de Git.
- Con un proveedor de IA en la nube, los datos que analices se envían a ese proveedor. Usa Ollama con
  un modelo local si no deben salir de tu equipo. Esto incluye el **navegador autónomo** (v1.3): con
  una IA en la nube, el contenido de las páginas que recorre sale de tu equipo.
- El **navegador autónomo** es opcional y se instala aparte. Todo su tráfico pasa por un proxy que
  valida el scope en cada petición (también en HTTPS); aun así, úsalo solo en programas que permitan
  automatización. Las cuentas de prueba se guardan sin cifrar junto a las claves: **no uses
  contraseñas personales** y crea cuentas dedicadas. Pide permiso antes de enviar o modificar datos,
  pero una web puede cambiar datos con un simple enlace que no lo aparente; revisa lo que hace en la
  ventana visible y usa **⏹ Parar** si algo no te encaja.
