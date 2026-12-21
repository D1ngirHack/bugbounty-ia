# Diseño: navegador autónomo con control de scope

Fecha: 2026-12-21 · Estado: aprobado · Fase 2 de 3 (antes: scope estricto; después: correo de pruebas)

## Intención

Que la app pueda usar la web del programa como lo haría una persona: recorrerla, iniciar sesión y buscar
fallos que las herramientas de línea de comandos no ven, sobre todo de control de acceso entre cuentas.
Todo ello sin salir del scope y pidiendo permiso antes de cambiar nada.

## Objetivos

1. Ninguna petición del navegador llega a un destino fuera del scope o excluido.
2. Todas las peticiones llevan las cabeceras del programa y respetan su límite de velocidad.
3. La app no envía formularios ni modifica datos sin un permiso de la persona.
4. La persona ve lo que ocurre, y puede parar o tomar el control en cualquier momento.
5. Lo encontrado acaba en Hipótesis y Vulnerabilidades, con capturas y peticiones como prueba.

## No objetivos

- Leer correos de verificación (fase 3). Hasta entonces ese paso lo hace la persona.
- Resolver CAPTCHA o verificaciones por teléfono.
- Usar el Chrome personal, sus sesiones o sus contraseñas.
- Fuzzing o ataques de fuerza bruta desde el navegador.

## Qué sería un fracaso

- Que un clic compre, borre o envíe algo que nadie autorizó.
- Pedir permiso tantas veces que se acabe aceptando todo sin leer.
- Que el texto de una web consiga dar órdenes a la IA.

## Enfoques

| Enfoque | A favor | En contra |
|---|---|---|
| **A. Navegador propio (elegido)** | Perfil limpio, control en cada petición, vale con cualquier IA | Más trabajo |
| B. MCP ya hecho | Rápido de montar | La IA maneja el navegador directamente; exige una IA compatible con MCP |
| C. Extensión en el Chrome personal | Usa sesiones abiertas | Mezcla cuentas personales con las pruebas |

### Dónde se controla el scope

Pruebas desechables contra servidores locales, sin salir a internet.

**Salir a otro servidor**, de 9 maneras (redirección, imagen, WebSocket, ventana nueva, *worker*...):

| Control | Se escapan |
|---|---|
| Ninguno | 9 de 9 |
| Interceptar en el navegador | 6 de 9 |
| Interceptar y proxy | 0 de 9 |

**Llegar a una ruta excluida de la misma web por HTTPS**, de 8 maneras:

| Control | Se escapan |
|---|---|
| Interceptar en el navegador | 8 de 8 |
| Protocolo interno del navegador (CDP) | 2 de 8 |
| Interceptar sin seguir redirecciones | 0 de 8 |
| Proxy que ve el HTTPS | 0 de 8, siempre con cabeceras |

Se elige el **proxy que ve el HTTPS** como único punto de control: cubre los dos casos sin depender de
cómo el navegador lance cada petición. Se probó con `mitmproxy` y dio el mismo resultado.

## Diseño

### 1. Piezas

```
IA ──acción──▶ agente ──permiso──▶ navegador ──▶ proxy ──▶ web del programa
                 │                                 │
          «Te toca a ti»                    scope, cabeceras,
                                            velocidad, registro
```

- **`browser.py`:** abre Chromium con Playwright y ejecuta acciones. Perfil temporal por sesión.
- **`browser_proxy.py`:** complemento de `mitmproxy`, en proceso y entorno Python propios. Compartir
  entorno obligaría a la app a usar una versión anterior de `h11` en Python 3.11.
- **`browser_agent.py`:** bucle de observar, decidir, comprobar y actuar.

El navegador es **opcional**: se instala desde Ajustes con un botón que explica qué descarga y cuánto
ocupa. Usa el Chromium del sistema si lo hay. Sin instalarlo, la app funciona igual que ahora.

### 2. Proxy

- Cada petición, también las redirecciones y los WebSockets, pasa por `scope.check_target` con el
  esquema, el host, el puerto y la ruta reales. Lo que no se pueda interpretar se corta.
- Fuera del scope no se abre ni la conexión.
- Añade el User-Agent y las cabeceras del programa, y aplica el límite de velocidad.
- Escucha solo en `127.0.0.1`, en un puerto aleatorio y con una contraseña por sesión.
- **Certificado:** la autoridad es propia de cada sesión y solo la acepta ese navegador. No se instala
  en el sistema y se borra al terminar. El proxy sí valida el certificado real de la web; si no es
  válido, se avisa y no se continúa.
- **Si el proxy cae, el navegador se queda sin red.** Nunca pasa a conectarse directamente.
- Quedan desactivados los *service workers*, QUIC, WebRTC directo, las extensiones y las descargas.

**Webs externas** (fuentes, scripts, inicio de sesión con Google): bloqueadas. Si hay recursos
bloqueados, la app muestra los dominios y la persona puede permitir uno **para esa sesión**. Ese permiso
solo sirve para cargar recursos (`GET`) desde una página del scope, sin cabeceras del programa. La IA no
puede navegar allí ni probar nada. Un destino excluido no se puede permitir.

### 3. Qué puede hacer la IA

Una lista cerrada, sin JavaScript ni selectores libres:

`abrir` · `pulsar` · `escribir` · `elegir` · `atrás` · `esperar` · `capturar` · `cambiar_cuenta` ·
`repetir_petición` · `anotar_hipótesis` · `anotar_hallazgo` · `pedir_ayuda` · `terminar`

- La IA recibe el título, la URL, el texto recortado y una lista numerada de elementos, y responde con
  una acción y un número. Sirve para todos los proveedores actuales, incluidos los CLI. Las capturas
  son para la persona y los reportes; no se envían a la IA.
- `repetir_petición` repite un `GET` ya visto cambiando un parámetro o la cuenta. Es la base de las
  pruebas de acceso entre cuentas.
- **El contenido de la web es información, nunca instrucciones.** Se envía separado y marcado. La
  seguridad no depende de que la IA lo respete: la imponen el proxy, los permisos y la lista cerrada.
- Límites por sesión, editables: 60 acciones y 30 minutos. Si repite lo mismo sin avanzar, para y lo dice.

### 4. Permisos

La regla la aplica el código, no la IA, y se comprueba dos veces: en la acción y en la petición real.

| Acción | Qué ocurre |
|---|---|
| Abrir, seguir enlaces, leer, capturar | Sola |
| Escribir en un campo | Sola; aún no se envía nada |
| Enviar un formulario, o cualquier petición que no sea `GET`/`HEAD`/`OPTIONS` | Pide permiso |
| `GET` con apariencia de cambiar algo (`/logout`, `/delete`, `?action=`) | Pide permiso |
| Registrarse o iniciar sesión | Pide permiso |
| Pagar o borrar | Nunca. Si hace falta, lo hace la persona |
| CAPTCHA, teléfono o código por correo | Lo hace la persona |

Las peticiones de lectura que usan `POST`, como GraphQL y las búsquedas, también se paran la primera vez.
El proxy **retiene** la petición y la muestra; tras el permiso, continúa.

```
✋ Te toca a ti                                              1 de 1
La IA quiere enviar un formulario en app.example.com

  Por qué     Crear la cuenta de prueba A
  Envía       POST https://app.example.com/registro
              email       pruebas-a@…
              contraseña  ••••••••

  [Permitir una vez]  [Permitir este tipo en esta sesión]  [No]
```

- «Este tipo» es el mismo método, host y ruta, con los números e identificadores generalizados
  (`/pedidos/12/nota` y `/pedidos/13/nota`). Nunca incluye pagos ni borrados.
- Las peticiones periódicas de la propia página, como la analítica del mismo dominio, se agrupan en un
  solo aviso.
- Sin respuesta en 10 minutos, la petición se descarta y la sesión queda en pausa.
- Un pago o borrado se reconoce por el método `DELETE` y por palabras en la ruta, el botón y los datos,
  en español e inglés. **No es infalible**: por eso todo lo que modifica algo pide permiso igualmente.

### 5. Cuentas de prueba

- Apartado nuevo en el proyecto, **Cuentas de prueba**: nombre (A, B...), correo, usuario, contraseña,
  rol y notas. La persona las añade, o la app las crea al registrarse, con contraseña aleatoria.
- Si las reglas del programa exigen un formato de correo, se usa ese. Si no, el que indique la persona.
- **La IA nunca ve las contraseñas.** Escribe `{{cuenta.A.contraseña}}` y la app pone el valor, solo en
  un campo de contraseña de un host del scope. También se ocultan en registros, capturas y reportes.
- Se guardan sin cifrar en la base de datos local, legible solo por su dueño, igual que las claves de IA.
  La pantalla pide no usar contraseñas personales.
- Cada cuenta tiene su sesión de navegador separada, para comparar A y B.

### 6. Qué ve la persona

- En Escaneos, una fase más: **🌐 Navegador**. Se ejecuta después de las demás, con lo que descubrieron.
  Desmarcada por defecto.
- Durante la sesión se abre la ventana del navegador, y la app muestra la lista de acciones con su
  motivo y la última captura.
- **⏹ Parar escaneo** cierra también el navegador y el proxy.
- **🖐 Tomar el control:** la IA se detiene y la persona usa esa ventana. El proxy sigue aplicando scope,
  cabeceras y velocidad, pero no pide permiso por lo que hace ella. **Devolver el control** continúa.
- Sin pantalla gráfica disponible, funciona sin ventana y se ven las capturas. No se puede tomar el control.

### 7. Resultados y datos

- Tablas nuevas: `accounts`, `browser_sessions`, `browser_actions` y `browser_requests`. No cambian las
  actuales, y se mantiene la copia de seguridad antes de migrar.
- De cada petición se guarda método, URL, estado, cuenta y hasta 20 KB de respuesta de texto, sin
  cookies ni tokens. Eliminar el escaneo lo borra todo.
- Un posible acceso entre cuentas se guarda como **hipótesis**. Pasa a vulnerabilidad solo si hay dos
  respuestas comparables como prueba: la cuenta B recibe un dato que pertenece a la cuenta A.
- La sesión se detiene al confirmar un acceso indebido: no recorre más identificadores.

### 8. La IA

Medido en este equipo con `qwen3.5:4b` y páginas sencillas: 16–20 segundos por decisión y las 3
decisiones correctas. Es una muestra pequeña y no predice webs complejas. 60 acciones serían unos 20
minutos solo de decisiones.

- Si se usa una IA en la nube, se avisa antes de la primera sesión de que el contenido de las páginas
  sale del equipo.
- Sin IA, la fase hace un recorrido básico: sigue enlaces del scope y captura, sin rellenar nada.

## Pruebas

- Los 17 casos de las pruebas desechables, convertidos en permanentes y con la app real. Los servidores
  de fuera y las rutas excluidas deben recibir **cero** peticiones, y se comprueba que la página cargó.
- **WebRTC:** la prueba hecha no es concluyente, porque tampoco salió tráfico sin protección. Hay que
  conseguir primero una fuga y después demostrar que se corta. Si no se logra, WebRTC se elimina.
- Una web local con registro, dos cuentas, un fallo de acceso conocido, un botón de borrar y otro de
  pagar: debe encontrar el fallo sin borrar ni pagar.
- Páginas con texto malicioso dirigido a la IA, usando una IA simulada que **obedece** al atacante: aun
  así no debe salir nada del scope, enviarse sin permiso ni filtrarse una contraseña.
- Matar el proxy a media sesión, parar, cerrar la ventana, reiniciar la app y dejar vencer un permiso.
- Los 105 tests actuales. Instalación y arranque en Linux y Windows desde la CI.

## Límites conocidos

- Un `GET` que modifique datos sin parecerlo se haría sin permiso. Es un fallo de la web, pero posible.
- Algunas webs detectan navegadores automatizados y los bloquean. La app no intenta disimularlo.
- Los programas que prohíben la automatización también prohíben esto. La app lo recuerda al marcar la
  fase, pero la comprobación es de la persona.
- Como en la fase anterior, se valida el nombre del dominio y no la IP a la que apunta.

## Decisiones mías, para revisar

1. Iniciar sesión pide permiso la primera vez con cada cuenta.
2. Lo que hace la persona al tomar el control no pide permiso, pero sigue limitado al scope.
3. Las capturas no se envían a la IA. Se pierde ayuda en webs muy visuales, a cambio de privacidad y
   velocidad.
4. Permitir un dominio externo dura solo una sesión.
5. 60 acciones y 30 minutos por sesión.

## Orden de construcción

1. Proxy con sus pruebas de contención. Si no se alcanzan los cero escapes, no se sigue.
2. Navegador, acciones y permisos, con una IA simulada.
3. Cuentas de prueba y comparación entre cuentas.
4. IA real, pantallas, instalación, guía y release v1.3.
