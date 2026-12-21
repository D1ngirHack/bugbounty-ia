# Diseño: scope estricto, cabeceras obligatorias y parada de escaneos

Fecha: 2026-12-21 · Estado: aprobado y publicado en v1.2.1 · Fase 1 de 3 (después: navegador y cuentas de prueba)

## Intención

Que la promesa del README sea cierta: nada de lo que la app ejecuta sola sale del scope ni toca una
exclusión, aunque la IA se equivoque o una web analizada intente manipularla. Es también la base del
navegador autónomo, que usará el mismo control en cada petición.

## Situación actual

`scope.validate_command` busca objetivos por la forma del texto e ignora lo que empieza por `-` o
contiene `/`. Comprobado sin ejecutar nada:

| Se cuela hoy | Ejemplo |
|---|---|
| Objetivo en una opción con `=` | `nuclei -u https://ok --target=https://fuera` |
| Dominio con ruta y sin esquema | `httpx -u https://ok -u fuera.com/login` |
| Rango mayor que el autorizado | `nmap 10.0.0.0/8` con `/24` en scope |
| Rango que contiene una exclusión | `nmap 10.0.0.0/24` con `10.0.0.5` excluida |
| Rangos y listas | `nmap 10.0.1-9.1-254`, `-iL lista.txt`, `-l hosts.txt` |
| Opciones peligrosas | `--os-shell`, `--dump-all`, `-oN`, `--script ruta`, `-code`, `-replay-proxy` |

Además: `;` dentro de una cabecera bloquea comandos válidos; las cabeceras de la plataforma dependen de
que la IA las escriba; los redirects y el crawling pueden salir del scope; no se puede parar un escaneo;
un reinicio lo deja «en marcha»; un timeout descarta la salida parcial.

## Objetivos

1. Un comando solo se ejecuta si la app entiende **todas** sus opciones y todos sus objetivos están dentro.
2. Las exclusiones ganan siempre, también dentro de rangos, rutas, redirects y crawling.
3. User-Agent y cabeceras obligatorias se añaden siempre, con IA o sin ella.
4. Parar un escaneo detiene el proceso en marcha y los pasos pendientes.

## No objetivos

- Navegador, correo y cuentas (fases 2 y 3).
- Aislar la red a nivel de sistema operativo.
- Controlar los comandos que la persona copia y ejecuta en su propia terminal.

## Qué sería un fracaso

- Bloquear tanto que haya que desactivar el control para trabajar.
- Bloquear sin explicar el motivo.

## Enfoques

| Enfoque | A favor | En contra |
|---|---|---|
| A. Ampliar la lista de cosas prohibidas | Cambio pequeño | Cada opción olvidada vuelve a ser un hueco |
| **B. Lista cerrada de opciones permitidas por herramienta (elegido)** | Lo desconocido no se ejecuta; conserva comandos editables y guías | Hay que describir cada herramienta |
| C. La IA solo da parámetros y la app construye el comando | El más cerrado | Rehace prompts, planes y guías; menos flexible |

B se propuso en la auditoría y se aceptó al pedir este diseño.

## Diseño

### 1. Coincidencia con el scope (`scope.py`)

- **Rangos:** permitido solo si está contenido por completo en uno autorizado. Si contiene exclusiones,
  solo nmap puede usarlo, y la app añade `--exclude` con ellas. En otra herramienta se bloquea.
- **URL con ruta dentro del scope:** `https://api.example.org/v1` autoriza `/v1` y `/v1/...`, no `/v10`
  ni el resto. Con ruta vacía o `/` autoriza toda la web en ese esquema y puerto.
- **URL con ruta excluida:** excluye esa ruta y lo que cuelga de ella, no toda la web.
- **Puertos:** un dominio o wildcard sin puerto autoriza todos; una URL, solo el suyo.
- Las rutas se normalizan antes de comparar (`..`, `%2e`, dobles barras). Lo ambiguo se bloquea.
- Se mantiene lo ya documentado: `*.example.com` cubre también `example.com`, y «Otro activo» nunca
  autoriza tráfico de red.

### 2. Comandos (`command_policy.py`, nuevo)

Cada herramienta declara sus opciones, con sus alias, y el tipo de cada valor:

- `objetivo`: se valida contra el scope. Se admite `--opcion valor` y `--opcion=valor`.
- `entero` con máximo, `texto`, `valor de una lista`, `cabecera` e `interruptor`.
- `diccionario`: solo ficheros dentro de SecLists o `/usr/share/wordlists`.

Reglas:

- Opción no declarada, argumento suelto inesperado o valor inválido: el paso **no se ejecuta solo**.
- No se declaran opciones que lean listas de objetivos, escriban ficheros, usen proxies, carguen
  scripts o plantillas propias, extraigan datos o abran una shell.
- Desaparece el bloqueo por `;`, `|` o `>`: no hay shell que los interprete.
- La validación devuelve los argumentos ya preparados, y son exactamente esos los que se ejecutan.

### 3. Lo que la app añade siempre

- **User-Agent y cabeceras** de la plataforma, sustituyendo `[username]`. Si la IA puso otro valor, gana
  el de Ajustes. Si falta el usuario o queda un marcador sin resolver, el paso pasa a manual.
  `[user-agent]` se sustituye por `BugBountyAI`.
- **Redirects:** desactivados, o limitados al mismo host. Un destino nuevo dentro del scope se sigue como
  paso aparte, tras validarlo.
- **Crawling:** katana queda limitado al host exacto, con las rutas excluidas marcadas como prohibidas.
- **nuclei:** sin plantillas de denegación de servicio, código ni fuerza bruta, y sin actualizarse solo.
  Los servidores externos de interacción (OAST) quedan desactivados, porque son terceros.
- **Velocidad:** máximo por programa, 10 peticiones/segundo por defecto y editable en Scope.

Si una herramienta instalada no permite cumplir una regla, su paso pasa a manual. Lo mismo ocurre con las
que recorren rutas por su cuenta (nuclei, nikto, fuzzing...) cuando el host está limitado por ruta o
tiene rutas excluidas y no se le pueden imponer.

Las fuentes pasivas (subfinder, amass, assetfinder, gau, waybackurls) consultan a terceros sobre el
dominio y no envían tráfico al objetivo. No llevan cabeceras, y cada host que devuelven se valida.

### 4. Qué ve la persona

| Estado del paso | Cuándo | Qué se muestra |
|---|---|---|
| Bloqueado | Objetivo fuera o excluido | El objetivo y la regla que lo impide. No se da la guía |
| Manual | Opción no reconocida o regla que no se puede imponer | Motivo, comando y guía |
| Cancelado | Escaneo parado | La salida obtenida hasta ese momento |

```
⛔ Bloqueado   nmap 10.0.0.0/8
   10.0.0.0/8 es mayor que el rango autorizado 10.0.0.0/24.

✋ Manual      sqlmap -u https://app.example.com/?id=1 --os-shell
   La app no ejecuta sola la opción --os-shell. Revisa si el programa la permite.
```

En Escaneos aparece **⏹ Parar escaneo** mientras esté activo. En Scope, el campo **Máximo de peticiones
por segundo**. «Probar el scope» usa las mismas reglas nuevas.

### 5. Parar y recuperar escaneos

- Cada herramienta se ejecuta en su propio grupo de procesos, para detener también a sus hijos: primero
  aviso y, a los 5 segundos, cierre forzado. En Windows se usa el mecanismo equivalente.
- Parar cancela los pasos pendientes y no lanza el análisis. Eliminar un escaneo activo lo para antes.
- Al arrancar, los escaneos que quedaron a medias se marcan como «Interrumpido».
- La salida se guarda según llega, también si se agota el tiempo o se para.
- Un solo escaneo activo por proyecto, para que el límite de velocidad tenga sentido.

### 6. Datos existentes

- La base de datos añade el límite de velocidad por proyecto, con 10 como valor inicial.
- No se modifica ningún scope guardado. Si un proyecto tiene URLs con ruta, Scope avisa de que ahora
  autorizan solo esa ruta.
- El fichero de la base de datos pasa a ser legible solo por su dueño (Linux y macOS).

## Pruebas

- Los casos de la tabla inicial, primero en rojo y después bloqueados.
- Cada opción declarada: forma corta, larga, con `=` y repetida.
- Todas las plantillas integradas pasan el control y son aceptadas por la herramienta instalada.
- Prueba real contra servidores en `127.0.0.1`: uno dentro y otro fuera, con redirects y enlaces
  cruzados. El de fuera debe recibir **cero** peticiones, y todas las del de dentro llevar las cabeceras.
- Parar un proceso con hijos, reiniciar a medias y agotar el tiempo.
- Los 64 tests actuales; solo cambian los que fijen un comportamiento que este diseño corrige.

## Límites conocidos

- Un dominio autorizado puede apuntar a una IP compartida con terceros. Se valida el nombre, no la IP.
- Un fallo de la propia herramienta podría saltarse sus límites. Aislar la red lo cubriría más adelante.

## Decisiones mías, para revisar

1. Las URL con ruta autorizan solo esa ruta. Hoy autorizan toda la web.
2. 10 peticiones por segundo por defecto.
3. OAST desactivado: se dejan de detectar en automático algunos fallos ciegos, como SSRF.
4. Un solo escaneo activo por proyecto.

## Cambios al probarlo con las herramientas reales

- `linkfinder`, `secretfinder` y `testssl.sh` son siempre manuales: las dos primeras siguen
  redirecciones y la última no permite limitar la velocidad. Las dos primeras salen del plan integrado.
- Scripts web de nmap (`-sC`): retirados, porque siguen redirecciones a dominios hermanos.
- `wafw00f` es manual si el programa exige User-Agent, porque lo quita en algunas peticiones.
- `dalfox` cuenta como herramienta que recorre rutas: prueba los formularios que encuentra.
- `sqlmap` lleva `--skip-waf`: con `--batch` se disfrazaba de navegador al sospechar de un WAF.
- `nikto` no ejecuta `put_del_test`, que sube y borra un fichero.
- `nuclei` solo usa plantillas HTTP y excluye las que contactan con terceros o con otros puertos.
- El límite de velocidad es una media: nuclei y arjun concentran peticiones en picos breves.
- Falta de un dato: en vez de pasar a manual, la app lo pide y continúa.

## Entrega

README, guía y `SECURITY.md` al día, y release v1.2.1.
