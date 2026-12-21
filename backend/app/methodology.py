"""Professional bug bounty methodology layer.

- WSTG-based interactive checklists per asset type (OWASP Web Security Testing Guide).
- Heuristic attack-hypothesis triage (works without LLM; the AI version lives in agent.py).
- Duplicate-risk scoring so you don't waste triage reputation on scanner noise.

Checklist commands use {asset} (full URL/base) and {host} (hostname) placeholders,
replaced when the checklist is instantiated for a concrete asset.
"""
import re

from . import cvss, scope, tools

# --------------------------------------------------------------------------
# WSTG checklists per asset type
# --------------------------------------------------------------------------

WSTG_TEMPLATES = {
    "auth": {
        "title": "Login, registro y sesiones",
        "icon": "🔐",
        "desc": "Autenticación, reset de contraseña, 2FA, JWT y gestión de sesión (WSTG-ATHN / WSTG-SESS).",
        "items": [
            {"id": "AUTH-01", "title": "Enumeración de usuarios (WSTG-ATHN-03)",
             "detail": "Compara respuesta, código HTTP y tiempo entre un usuario existente y uno inexistente en login, registro y reset. Diferencias = enumeración.",
             "command": "curl -sk -X POST {asset}/login -H 'Content-Type: application/json' -d '{\"email\":\"noexiste-xyz@example.com\",\"password\":\"x\"}' -w '\\n%{http_code} %{time_total}s'"},
            {"id": "AUTH-02", "title": "Rate limiting en login (WSTG-ATHN-04)",
             "detail": "Solo si el programa lo permite. 20-30 intentos fallidos seguidos: ¿aparece 429, captcha o bloqueo? Sin protección = fuerza bruta posible.",
             "command": "ffuf -u {asset}/login -X POST -d 'email=test@test.com&password=FUZZ' -w {seclists}/Passwords/Common-Credentials/10k-most-common.txt -mc all -t 3 -rate 3 -s"},
            {"id": "AUTH-03", "title": "Política de contraseñas y credenciales por defecto (WSTG-ATHN-09)",
             "detail": "¿Acepta '123456'? ¿Hay usuarios de servicio con credenciales por defecto (admin/admin)? Solo con cuentas propias o permitidas por el programa.",
             "command": ""},
            {"id": "AUTH-04", "title": "Fijación de sesión (WSTG-SESS-03)",
             "detail": "Anota el ID de sesión ANTES de loguearte. Si tras el login sigue siendo el mismo, hay session fixation.",
             "command": "curl -sk -i {asset}/login | grep -i set-cookie"},
            {"id": "AUTH-05", "title": "JWT: alg=none, firma débil, expiración (WSTG-SESS-01)",
             "detail": "Decodifica el JWT (jwt.io). Prueba alg=none, secreto débil con jwt_tool/hashcat, tokens sin exp o expirados aceptados.",
             "command": "jwt_tool <TOKEN> -M at"},
            {"id": "AUTH-06", "title": "Reset de contraseña: Host header injection",
             "detail": "Pide un reset con Host/X-Forwarded-Host apuntando a tu servidor. Si el enlace del email lleva tu dominio, robas el token al hacer clic la víctima.",
             "command": "curl -sk -X POST {asset}/reset -H 'Host: attacker.example' -H 'Content-Type: application/json' -d '{\"email\":\"victima-cuenta-propia@test.com\"}'"},
            {"id": "AUTH-07", "title": "Reset: token reutilizable, predecible o sin expiración",
             "detail": "Usa el mismo token dos veces, espera 24h, compara varios tokens entre sí (¿timestamp? ¿secuencial?). Todo eso es reportable.",
             "command": ""},
            {"id": "AUTH-08", "title": "Bypass de 2FA",
             "detail": "Tras introducir usuario+pass, accede directamente a la URL post-2FA. Prueba reutilizar un código válido, respuesta JSON manipulada, o endpoint alternativo sin 2FA.",
             "command": "curl -sk {asset}/dashboard -H 'Cookie: session=<sesion-sin-2fa-completado>'"},
            {"id": "AUTH-09", "title": "Logout no invalida la sesión en servidor (WSTG-SESS-06)",
             "detail": "Guarda tu cookie/token, haz logout y reutilízalo. Si sigue funcionando, la sesión no se revoca.",
             "command": "curl -sk {asset}/api/me -H 'Cookie: session=<TOKEN-ANTERIOR-AL-LOGOUT>'"},
            {"id": "AUTH-10", "title": "OAuth: redirect_uri abierto (WSTG-ATHN-05)",
             "detail": "En el flujo OAuth cambia redirect_uri a tu dominio (o un open redirect del propio sitio). Si el code/token llega ahí, es account takeover.",
             "command": ""},
        ],
    },
    "api": {
        "title": "API REST / GraphQL",
        "icon": "🔌",
        "desc": "IDOR/BOLA, mass assignment, autorización por función y GraphQL (WSTG-ATHZ / WSTG-APIT).",
        "items": [
            {"id": "API-01", "title": "IDOR / BOLA con dos cuentas (WSTG-ATHZ-04)",
             "detail": "Crea dos cuentas de prueba A y B. Con el token de B, pide recursos de A cambiando el ID. 200 con datos de A = IDOR (el bug mejor pagado).",
             "command": "curl -sk {asset}/api/users/<ID_DE_A> -H 'Authorization: Bearer <TOKEN_DE_B>'"},
            {"id": "API-02", "title": "Mass assignment",
             "detail": "En actualización de perfil/objeto añade campos que la UI no envía: role, is_admin, plan, balance. Si el servidor los acepta, escalada de privilegios.",
             "command": "curl -sk -X PUT {asset}/api/users/me -H 'Authorization: Bearer <TOKEN>' -H 'Content-Type: application/json' -d '{\"name\":\"test\",\"role\":\"admin\"}'"},
            {"id": "API-03", "title": "BFLA: endpoints admin con usuario normal",
             "detail": "Descubre rutas admin (JS, docs, /api/admin/*) y llámalas con token de usuario sin privilegios. La autorización debe fallar en servidor, no ocultarse en la UI.",
             "command": "curl -sk {asset}/api/admin/users -H 'Authorization: Bearer <TOKEN-USUARIO-NORMAL>'"},
            {"id": "API-04", "title": "Métodos HTTP y override",
             "detail": "Si GET /api/recurso funciona pero DELETE está 'protegido', prueba X-HTTP-Method-Override, X-Method-Override o cambiar el método real.",
             "command": "curl -sk -X POST {asset}/api/users/123 -H 'X-HTTP-Method-Override: DELETE' -H 'Authorization: Bearer <TOKEN>'"},
            {"id": "API-05", "title": "GraphQL: introspection habilitada",
             "detail": "Introspection expone todo el esquema (tipos, queries, mutations ocultas). Busca luego mutations sin autorización.",
             "command": "curl -sk -X POST {asset}/graphql -H 'Content-Type: application/json' -d '{\"query\":\"{__schema{types{name fields{name}}}}\"}'"},
            {"id": "API-06", "title": "Excessive data exposure",
             "detail": "Compara la respuesta JSON con lo que pinta la UI: emails, hashes, tokens o campos internos que el frontend descarta son leakage reportable.",
             "command": "curl -sk {asset}/api/me -H 'Authorization: Bearer <TOKEN>'"},
            {"id": "API-07", "title": "Versiones antiguas de la API",
             "detail": "Si existe /api/v2/, prueba /api/v1/ con las mismas peticiones: a menudo les faltan los controles de autorización nuevos.",
             "command": "curl -sk {asset}/api/v1/users/<ID_DE_A> -H 'Authorization: Bearer <TOKEN_DE_B>'"},
            {"id": "API-08", "title": "Content-type confusion / XXE",
             "detail": "Cambia application/json por application/xml con un body XML (XXE) o form-urlencoded. Parsers legacy pueden procesarlo.",
             "command": "curl -sk -X POST {asset}/api/endpoint -H 'Content-Type: application/xml' -d '<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/hostname\">]><r>&x;</r>'"},
            {"id": "API-09", "title": "Rate limiting y coste por petición",
             "detail": "Sin DoS: comprueba si hay límite en endpoints caros (búsquedas, exports, envío de emails/SMS). 50 peticiones seguidas bastan para demostrarlo.",
             "command": "for i in $(seq 1 20); do curl -sk -o /dev/null -w '%{http_code}\\n' {asset}/api/search?q=test; done"},
        ],
    },
    "upload": {
        "title": "Subida de archivos",
        "icon": "📁",
        "desc": "Bypass de extensiones, XSS almacenado vía SVG, traversal y exposición de archivos (WSTG-BUSL).",
        "items": [
            {"id": "UPL-01", "title": "Bypass de extensión",
             "detail": "Según el stack prueba .php5, .phtml, .phar, doble extensión (x.php.jpg), mayúsculas (x.PhP) o null byte en nombre. Sube siempre un PoC inocuo (phpinfo), nunca una webshell real.",
             "command": "curl -sk -X POST {asset}/upload -F 'file=@poc.php.jpg'"},
            {"id": "UPL-02", "title": "Content-Type spoofing",
             "detail": "Envía contenido HTML/PHP declarando image/jpeg. Si el servidor confía en el Content-Type del cliente, hay bypass.",
             "command": "curl -sk -X POST {asset}/upload -F 'file=@poc.php;type=image/jpeg'"},
            {"id": "UPL-03", "title": "XSS almacenado vía SVG",
             "detail": "Sube un SVG con <svg xmlns=... onload=alert(document.domain)> o script embebido. Si se sirve inline desde el dominio principal, es XSS almacenado.",
             "command": "printf '<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(document.domain)\"/>' > poc.svg && curl -sk -X POST {asset}/upload -F 'file=@poc.svg'"},
            {"id": "UPL-04", "title": "Path traversal en el nombre de archivo",
             "detail": "filename=\"../../poc.txt\" o \"..\\\\..\\\\poc.txt\". Verifica dónde acaba el archivo; escritura fuera del directorio previsto = crítico.",
             "command": "curl -sk -X POST {asset}/upload -F 'file=@poc.txt;filename=../../poc.txt'"},
            {"id": "UPL-05", "title": "Acceso público y URLs predecibles",
             "detail": "Tras subir, ¿la URL es secuencial o pública sin auth? Prueba acceder al archivo de OTRA cuenta (IDOR de archivos) y listing del bucket.",
             "command": "curl -sk -i {asset}/uploads/<ID-1>/poc.txt"},
            {"id": "UPL-06", "title": "Procesamiento de imágenes (ImageTragick y similares)",
             "detail": "Si el backend redimensiona imágenes, identifica la librería y versión. Prueba PoCs conocidos de ImageMagick/Ghostscript SOLO si el programa lo permite.",
             "command": ""},
            {"id": "UPL-07", "title": "Content sniffing sin X-Content-Type-Options",
             "detail": "Sube un .txt/.jpg con HTML dentro. Si el navegador lo interpreta como HTML (falta nosniff), XSS.",
             "command": "curl -sk -i {asset}/uploads/poc.jpg | grep -i -e content-type -e nosniff"},
        ],
    },
    "payments": {
        "title": "Pagos, carritos y cupones",
        "icon": "💳",
        "desc": "Manipulación de precios, cantidades negativas, race conditions y webhooks (WSTG-BUSL-0x).",
        "items": [
            {"id": "PAY-01", "title": "Manipulación de precio en la petición",
             "detail": "Intercepta el checkout (Burp). Cambia price/amount/total a 1 o 0.01. Si el backend confía en el cliente, compra a precio arbitrario. Usa importes mínimos y no completes compras reales sin permiso.",
             "command": ""},
            {"id": "PAY-02", "title": "Cantidades negativas / decimales",
             "detail": "quantity=-1 o 0.5 en el carrito: puede generar saldo a favor, saltar mínimos o romper el cálculo del total.",
             "command": "curl -sk -X POST {asset}/api/cart -H 'Content-Type: application/json' -d '{\"item_id\":1,\"quantity\":-1}'"},
            {"id": "PAY-03", "title": "Cambio de divisa tras el cálculo",
             "detail": "Calcula el total en EUR y cambia currency a una divisa débil (o viceversa) antes de pagar: 100 EUR pagados como 100 IDR.",
             "command": ""},
            {"id": "PAY-04", "title": "Cupones: reutilización y stacking",
             "detail": "Aplica el mismo cupón dos veces, cupones exclusivos juntos, o cupón tras el pago. Cuenta el descuento final.",
             "command": ""},
            {"id": "PAY-05", "title": "Race condition al canjear saldo/cupón",
             "detail": "Lanza 10-20 peticiones EN PARALELO del mismo canje con saldo para una sola. Si se canjea N veces, es race condition (impacto económico directo).",
             "command": "seq 1 15 | xargs -P 15 -I{} curl -sk -X POST {asset}/api/redeem -H 'Authorization: Bearer <TOKEN>' -d 'code=CUPOUNICO'"},
            {"id": "PAY-06", "title": "Saltar el paso de pago",
             "detail": "Accede directamente al endpoint/URL de confirmación o éxito sin pasar por la pasarela. ¿El pedido se marca pagado?",
             "command": "curl -sk {asset}/checkout/success?order_id=<ID>"},
            {"id": "PAY-07", "title": "Webhook de pago falsificable",
             "detail": "Si el webhook de confirmación no verifica firma (Stripe-Signature etc.), envía tú el evento 'payment succeeded' de un pedido propio impagado.",
             "command": "curl -sk -X POST {asset}/webhooks/payment -H 'Content-Type: application/json' -d '{\"event\":\"payment.succeeded\",\"order_id\":\"<ID>\"}'"},
            {"id": "PAY-08", "title": "Reembolsos duplicados",
             "detail": "Solicita el reembolso dos veces en paralelo o tras un reembolso parcial. Doble devolución = impacto económico.",
             "command": ""},
        ],
    },
    "websocket": {
        "title": "WebSockets",
        "icon": "🔗",
        "desc": "CSWSH, autenticación del handshake e inyección/IDOR en mensajes (WSTG-CLNT-10).",
        "items": [
            {"id": "WS-01", "title": "Cross-Site WebSocket Hijacking (CSWSH)",
             "detail": "Haz el handshake con Origin de otro dominio. Si responde 101 y la sesión va por cookie, cualquier web puede leer el socket de la víctima.",
             "command": "curl -sk -i -N -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Origin: https://attacker.example' -H 'Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==' -H 'Sec-WebSocket-Version: 13' -H 'Cookie: session=<TOKEN>' {asset}/ws"},
            {"id": "WS-02", "title": "Handshake sin autenticación",
             "detail": "Repite el handshake SIN cookie/token. Si acepta y recibe datos, el socket es público.",
             "command": "curl -sk -i -N -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==' -H 'Sec-WebSocket-Version: 13' {asset}/ws"},
            {"id": "WS-03", "title": "IDOR en mensajes",
             "detail": "Dentro del socket cambia IDs de usuario/canal/sala en los mensajes JSON. ¿Recibes datos de otros usuarios?",
             "command": ""},
            {"id": "WS-04", "title": "Inyección a través de mensajes",
             "detail": "Envía payloads XSS/SQLi en campos que se retransmiten a otros clientes (chat, notificaciones). XSS vía websocket suele filtrarse menos.",
             "command": ""},
            {"id": "WS-05", "title": "Límites de mensajes y tamaño",
             "detail": "Sin flood masivo: comprueba si hay límite de tamaño/velocidad por conexión. Ausencia total = abuso de recursos reportable como low/medium.",
             "command": ""},
        ],
    },
    "logic": {
        "title": "Lógica de negocio e infraestructura",
        "icon": "🧠",
        "desc": "Bypass de workflows, escalada, CORS, SSRF, takeover y cache poisoning (WSTG-BUSL / WSTG-INPV).",
        "items": [
            {"id": "LOG-01", "title": "Bypass de workflow",
             "detail": "Enumera los pasos de un flujo (registro→verificación→pago→alta) y salta alguno llamando al endpoint final directamente. El estado debe validarse en servidor.",
             "command": ""},
            {"id": "LOG-02", "title": "Escalada horizontal y vertical",
             "detail": "Con cuenta normal: accede a datos de otro usuario (horizontal) y a funciones de admin (vertical). Documenta ambos con las dos cuentas de prueba.",
             "command": ""},
            {"id": "LOG-03", "title": "Race conditions en acciones únicas",
             "detail": "Votar, seguir, retirar saldo, aceptar invitación… lanza la misma acción en paralelo y cuenta cuántas veces se aplica.",
             "command": "seq 1 15 | xargs -P 15 -I{} curl -sk -X POST {asset}/api/vote -H 'Authorization: Bearer <TOKEN>' -d 'item=1'"},
            {"id": "LOG-04", "title": "CORS mal configurado",
             "detail": "Origin arbitrario reflejado + Access-Control-Allow-Credentials: true = robo de datos autenticados desde cualquier web. Prueba también null y subdominios.",
             "command": "curl -sk -i {asset}/api/me -H 'Origin: https://evil.example' | grep -i access-control"},
            {"id": "LOG-05", "title": "Host header poisoning",
             "detail": "Cambia Host/X-Forwarded-Host y observa enlaces generados (reset, emails) y respuestas cacheadas. Puede envenenar caché o robar tokens.",
             "command": "curl -sk -i {asset}/ -H 'X-Forwarded-Host: attacker.example'"},
            {"id": "LOG-06", "title": "Open redirect → cadena OAuth",
             "detail": "Busca parámetros next/redirect/url/returnTo. Un open redirect solo es low, pero encadenado con OAuth (robo de code) es high/critical.",
             "command": "curl -sk -i '{asset}/redirect?next=https://evil.example' | grep -i location"},
            {"id": "LOG-07", "title": "SSRF en webhooks, imports y generación de PDF",
             "detail": "Cualquier función que acepte una URL (avatar por URL, webhook, import, render PDF): apúntala a tu servidor interactsh/Burp Collaborator. Respuesta del servidor = SSRF; escala a metadata cloud si es posible.",
             "command": "curl -sk -X POST {asset}/api/webhook -H 'Content-Type: application/json' -d '{\"url\":\"https://<TU-ID>.oast.fun\"}'"},
            {"id": "LOG-08", "title": "Subdomain takeover (CNAME colgante)",
             "detail": "Subdominios con CNAME a servicios externos (GitHub Pages, Heroku, S3, Azure…) que ya no existen: reclama el servicio y sirve contenido en su dominio.",
             "command": "dig CNAME <SUB>.{host} +short && curl -sk -i https://<SUB>.{host}"},
            {"id": "LOG-09", "title": "Web cache poisoning",
             "detail": "Cabeceras no incluidas en la cache key (X-Forwarded-Host, X-Original-URL) que se reflejan en respuestas cacheadas. Verifica en una URL de poco tráfico y con cabecera inocua.",
             "command": "curl -sk -i {asset}/ -H 'X-Forwarded-Host: attacker.example' && curl -sk -i {asset}/"},
            {"id": "LOG-10", "title": "Ficheros y rutas sensibles",
             "detail": "De lo descubierto por ffuf/gau: .git/, .env, backups (.bak, .sql), /server-status, swagger.json, actuator. Credenciales dentro = critical.",
             "command": "curl -sk -i {asset}/.git/config && curl -sk -i {asset}/.env"},
        ],
    },
}


def template_list() -> list:
    return [
        {"key": k, "title": v["title"], "icon": v["icon"], "desc": v["desc"], "items": len(v["items"])}
        for k, v in WSTG_TEMPLATES.items()
    ]


def instantiate(template_key: str, asset: str) -> dict:
    tpl = WSTG_TEMPLATES[template_key]
    host = scope.host_of(asset) or asset
    asset = asset.rstrip("/")
    items = []
    for item in tpl["items"]:
        items.append({
            **item,
            "detail": tools.resolve_paths(item["detail"]).replace("{asset}", asset).replace("{host}", host),
            "command": tools.resolve_paths(item["command"]).replace("{asset}", asset).replace("{host}", host),
            "done": False,
        })
    return {"template": template_key, "title": f"{tpl['icon']} {tpl['title']} — {host}", "asset": asset, "items": items}


# --------------------------------------------------------------------------
# Heuristic attack-hypothesis triage (no LLM required)
# --------------------------------------------------------------------------

INTERESTING_HOST_RE = re.compile(
    r"\b((?:[a-z0-9-]+\.)*[a-z0-9-]*(?:staging|dev|test|internal|admin|portal|vpn|jenkins|"
    r"grafana|kibana|jira|backup|old|beta|uat|preprod|corp)[a-z0-9-]*(?:\.[a-z0-9-]+)+)\b", re.I)
PARAM_URL_RE = re.compile(r"https?://[^\s\"'<>]+[?&](id|user_id|uid|account|file|path|url|redirect|next|dest|callback|doc|order)=", re.I)
SECRET_RE = re.compile(r"(api[_-]?key|secret[_-]?key|access[_-]?token|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA )?PRIVATE KEY)", re.I)
JS_URL_RE = re.compile(r"https?://[^\s\"'<>]+\.js\b", re.I)


def heuristic_hypotheses(project: dict, steps: list) -> list:
    """Derive prioritized manual-attack hypotheses from tool outputs, without LLM."""
    blob = "\n".join(s.get("output", "") for s in steps if s.get("output"))
    hyps = []

    def in_scope(host):
        return scope.host_in_scope(host, project)

    hosts = []
    for m in INTERESTING_HOST_RE.finditer(blob):
        h = m.group(1).lower()
        if h not in hosts and in_scope(h):
            hosts.append(h)
    for h in hosts[:3]:
        hyps.append({
            "title": f"Activo sensible expuesto: {h}",
            "asset": h, "category": "takeover", "priority": "high",
            "rationale": "El nombre del host sugiere entorno interno/no productivo. Estos activos suelen tener menos controles, datos reales o servicios colgantes (takeover).",
            "checklist": [
                {"title": "Fingerprint del servicio", "detail": "Identifica qué corre y si pide autenticación.", "command": f"curl -sk -i https://{h} | head -40", "done": False},
                {"title": "¿CNAME colgante?", "detail": "Si el CNAME apunta a un servicio externo inexistente, reclama el servicio (takeover).", "command": f"dig CNAME {h} +short", "done": False},
                {"title": "Rutas y paneles", "detail": "Busca /admin, /login, /api, swagger, actuator.", "command": f"ffuf -u https://{h}/FUZZ -w {tools.seclists_dir()}/Discovery/Web-Content/common.txt -mc 200,301,302,403 -rate 30", "done": False},
            ],
        })

    param_urls = []
    for m in PARAM_URL_RE.finditer(blob):
        u = m.group(0)
        if u not in param_urls and scope.is_in_scope(u, project):
            param_urls.append(u)
    for u in param_urls[:3]:
        param = re.search(r"[?&]([a-z_]+)=$", u, re.I)
        pname = (param.group(1) if param else "id").lower()
        if pname in ("url", "redirect", "next", "dest", "callback"):
            title, cat = f"Posible open redirect / SSRF en parámetro '{pname}'", "ssrf"
            steps_cl = [
                {"title": "Redirección externa", "detail": "Sustituye el valor por tu dominio y observa el Location o el comportamiento.", "command": f"curl -sk -i '{u}https://evil.example' | grep -i location", "done": False},
                {"title": "¿Petición del servidor?", "detail": "Apunta a interactsh/Collaborator: si el servidor te visita, es SSRF.", "command": f"curl -sk '{u}https://<TU-ID>.oast.fun'", "done": False},
            ]
        elif pname in ("file", "path", "doc"):
            title, cat = f"Posible LFI / path traversal en '{pname}'", "logic"
            steps_cl = [
                {"title": "Traversal básico", "detail": "Prueba secuencias ../ y observa errores o contenido.", "command": f"curl -sk '{u}../../../../etc/passwd'", "done": False},
                {"title": "Variantes codificadas", "detail": "URL-encode doble y rutas absolutas según el stack.", "command": f"curl -sk '{u}%2e%2e%2f%2e%2e%2fetc%2fpasswd'", "done": False},
            ]
        else:
            title, cat = f"Posible IDOR en parámetro '{pname}'", "idor"
            steps_cl = [
                {"title": "Cambia el ID con otra cuenta", "detail": "Con la sesión de la cuenta B, pide el objeto de la cuenta A.", "command": f"curl -sk '{u}<ID_DE_A>' -H 'Cookie: session=<TOKEN_DE_B>'", "done": False},
                {"title": "IDs vecinos y formatos", "detail": "Prueba ID±1, UUIDs de otros objetos, arrays e IDs negativos.", "command": "", "done": False},
                {"title": "Métodos de escritura", "detail": "Si lees datos ajenos, prueba PUT/DELETE sobre el mismo objeto (impacto mayor).", "command": f"curl -sk -X PUT '{u}<ID_DE_A>' -H 'Cookie: session=<TOKEN_DE_B>'", "done": False},
            ]
        hyps.append({"title": title, "asset": u, "category": cat, "priority": "high",
                     "rationale": f"URL con parámetro '{pname}' descubierta en el recon. Los parámetros que referencian objetos o destinos son la fuente nº1 de bugs de lógica bien pagados.",
                     "checklist": steps_cl})

    if SECRET_RE.search(blob):
        hyps.append({
            "title": "Posibles secretos/credenciales en respuestas o JS",
            "asset": project["in_scope"][0]["value"] if project["in_scope"] else "",
            "category": "secrets", "priority": "high",
            "rationale": "Los patrones de api_key/token/clave privada aparecen en las salidas. Un secreto válido = acceso directo, suele ser critical.",
            "checklist": [
                {"title": "Localiza el fichero exacto", "detail": "Vuelve a la salida del paso que lo contenía y abre el JS/respuesta completo.", "command": "", "done": False},
                {"title": "Valida el secreto SIN abusar", "detail": "Comprueba validez con la llamada mínima (p. ej. quién-soy de la API). No exfiltres datos.", "command": "", "done": False},
                {"title": "Documenta alcance", "detail": "Anota qué permite el secreto y desde cuándo está expuesto (wayback).", "command": "", "done": False},
            ],
        })

    js_urls = list(dict.fromkeys(m.group(0) for m in JS_URL_RE.finditer(blob)))
    js_urls = [u for u in js_urls if scope.is_in_scope(u, project)][:2]
    for u in js_urls:
        hyps.append({
            "title": f"Análisis profundo de JS: {u.split('/')[-1]}",
            "asset": u, "category": "secrets", "priority": "medium",
            "rationale": "Los bundles JS contienen endpoints ocultos, feature flags y a veces claves. Analízalos antes de escanear a ciegas.",
            "checklist": [
                {"title": "Extrae endpoints y rutas", "detail": "Busca rutas de API, dominios y paths dentro del bundle.", "command": f"curl -sk '{u}' | grep -oE '\"(/[a-zA-Z0-9_/.-]+)\"' | sort -u | head -50", "done": False},
                {"title": "Busca secretos", "detail": "api keys, tokens, URLs internas, credenciales de servicios.", "command": f"curl -sk '{u}' | grep -oiE '(api[_-]?key|secret|token|bearer)[^,;]{{0,80}}' | head -30", "done": False},
                {"title": "Endpoints ocultos → pruebas de autorización", "detail": "Cada ruta nueva encontrada: pruébala sin sesión y con sesión de otro rol.", "command": "", "done": False},
            ],
        })

    if not hyps:
        first = project["in_scope"][0]["value"] if project["in_scope"] else ""
        hyps.append({
            "title": "Mapeo manual de la aplicación con dos cuentas",
            "asset": first, "category": "logic", "priority": "medium",
            "rationale": "Las salidas automáticas no muestran señales claras. El siguiente paso profesional es navegar la app con Burp y dos cuentas de prueba y aplicar los checklists WSTG por tipo de activo.",
            "checklist": [
                {"title": "Navega todo con Burp", "detail": "Proxy + sitemap completo de la app autenticado. Apunta cada rol, cada objeto con ID y cada flujo de varios pasos.", "command": "", "done": False},
                {"title": "Instancia los checklists WSTG", "detail": "Login → checklist auth; API → checklist api; etc. Marca el progreso.", "command": "", "done": False},
                {"title": "Prioriza lo raro", "detail": "Endpoints internos, parámetros de destino y funciones de dinero son donde viven los bugs caros.", "command": "", "done": False},
            ],
        })
    return hyps[:8]


# --------------------------------------------------------------------------
# Duplicate-risk heuristic
# --------------------------------------------------------------------------

SCANNER_TYPES = ("cve-", "missing", "header", "tls", "ssl", "clickjack", "directory listing",
                 "version disclosure", "default", "exposed panel", "information disclosure",
                 "open redirect", "cors", "spf", "dmarc", "dnssec", "cookie", "httponly", "secure flag")
LOGIC_TYPES = ("idor", "bola", "bfla", "logic", "race", "takeover", "auth", "privilege",
               "mass assignment", "ssrf", "rce", "account", "business")


def dup_heuristic(finding: dict, project: dict) -> dict:
    """Estimate duplicate risk 0-100 from the nature of the finding."""
    text = f"{finding.get('title','')} {finding.get('vuln_type','')}".lower()
    sev = finding.get("severity", "info")
    score = {"critical": 30, "high": 40, "medium": 55, "low": 70, "info": 85}.get(sev, 60)
    notes = []
    is_logic = any(t in text for t in LOGIC_TYPES)
    if is_logic:
        score = min(score, 25)
        notes.append("Bug de lógica/control de acceso: baja probabilidad de duplicado, alto valor.")
    elif any(t in text for t in SCANNER_TYPES):
        score = max(score, 80)
        notes.append("Hallazgo típico de escáner: en programas públicos suele estar ya reportado (o ser informative).")
    if finding.get("source") == "ai":
        score = min(100, score + 5)
    platform = (project.get("platform") or "").lower()
    if platform in ("hackerone", "bugcrowd", "intigriti", "yeswehack"):
        score = min(100, score + 5)
        notes.append("Programa en plataforma pública con muchos investigadores: el ruido de escáner se duplica rápido.")
    asset = (finding.get("asset") or "").lower()
    if any(x in asset for x in ("staging", "dev", "internal", "uat", "beta", "old")):
        score = max(0, score - 15)
        notes.append("Activo poco obvio: menos investigadores lo miran, menos duplicados.")
    risk = "high" if score >= 70 else ("medium" if score >= 40 else "low")
    if risk == "high":
        notes.append("Antes de enviar: busca en hacktivity/reportes divulgados y aporta una cadena de explotación con impacto real que te diferencie.")
    elif risk == "medium":
        notes.append("Verifica que no sea un known-issue del programa y demuestra impacto concreto más allá del detection.")
    else:
        notes.append("Buen candidato: reprodúcelo con la guía, documenta impacto y envíalo cuanto antes (aquí gana el primero).")
    return {"dup_score": score, "dup_risk": risk, "dup_notes": " ".join(notes)}


DUP_SYSTEM = """Eres un analista de triage de bug bounty (HackerOne/Bugcrowd). Evalúa la probabilidad
de que un hallazgo sea DUPLICADO o informative en un programa público, y cómo diferenciarlo.
Considera: tipo de bug, si lo encuentra cualquier escáner, el activo, la severidad y el programa.
Devuelve SOLO JSON:
{"score": 0-100, "risk": "low|medium|high",
 "notes": "explicación en español",
 "advice": "cómo verificar si es duplicado y cómo aportar valor diferencial antes de enviar"}"""


# --------------------------------------------------------------------------
# Report-worthiness + bounty / payout estimation (P1–P5)
# --------------------------------------------------------------------------

PRIORITY_ORDER = ("P1", "P2", "P3", "P4", "P5")

PRIORITY_LABELS = {
    "P1": "Crítico: RCE, toma de control, fuga masiva de datos",
    "P2": "Alto: acceso no autorizado relevante o impacto serio",
    "P3": "Medio: impacto limitado pero demostrable",
    "P4": "Bajo: fuga o cambio menor",
    "P5": "Informativo: sin impacto de seguridad (normalmente no se paga)",
}

# Rangos orientativos (mínimo, máximo) por prioridad y plataforma. Son solo una
# referencia para priorizar el trabajo: el pago real depende del programa, del
# impacto demostrado y de la decisión del triage (programas privados o críticos
# pueden pagar bastante más).
PAYOUT_TABLES = {
    "hackerone": {"currency": "USD", "ranges": {
        "P1": (2000, 10000), "P2": (1000, 5000), "P3": (500, 2000),
        "P4": (100, 1000), "P5": (0, 250)}},
    "bugcrowd": {"currency": "USD", "ranges": {
        "P1": (1500, 8000), "P2": (800, 4000), "P3": (250, 1500),
        "P4": (50, 500), "P5": (0, 0)}},
    "intigriti": {"currency": "EUR", "ranges": {
        "P1": (1000, 7500), "P2": (500, 3500), "P3": (200, 1500),
        "P4": (50, 500), "P5": (0, 0)}},
    "yeswehack": {"currency": "EUR", "ranges": {
        "P1": (1000, 8000), "P2": (500, 4000), "P3": (200, 1500),
        "P4": (50, 500), "P5": (0, 0)}},
    "synack": {"currency": "USD", "ranges": {
        "P1": (5000, 20000), "P2": (2000, 10000), "P3": (500, 3000),
        "P4": (100, 1000), "P5": (0, 0)}},
    "generic": {"currency": "USD", "ranges": {
        "P1": (1000, 8000), "P2": (500, 4000), "P3": (200, 1500),
        "P4": (50, 500), "P5": (0, 100)}},
}

VDP_HINTS = (
    "vdp", "vulnerability disclosure", "sin compensación", "sin compensacion",
    "sin recompensa", "no bounty", "no monetary", "no reward", "no compensation",
    "without compensation", "swag", "hall of fame", "reputación", "reputacion",
)
BOUNTY_HINTS = ("bounty", "recompensa", "reward", "pagamos", "we pay", "usd", "eur", "€", "$")
NETWORK_SCOPE_TYPES = ("domain", "wildcard", "url", "ip", "cidr")

# Hallazgos que las reglas del programa suelen listar como "fuera de alcance"
# cuando son de severidad baja o informativa. Solo se usan si las reglas
# contienen una sección de exclusiones ("no reportar", "fuera de alcance"...).
RULE_EXCLUSION_TERMS = {
    "csp": ("csp", "content-security-policy"),
    "clickjacking": ("clickjacking",),
    "missing header": ("cabeceras", "headers", "hardening"),
    "cabecera": ("cabeceras", "headers", "hardening"),
    "ssl": ("ssl", "tls"),
    "tls": ("ssl", "tls"),
    "spf": ("spf", "dkim", "dmarc"),
    "dmarc": ("spf", "dkim", "dmarc"),
    "open redirect": ("open redirect",),
    "csv": ("csv injection",),
    "self-xss": ("self-xss",),
    "rate limit": ("rate limiting", "rate limit"),
    "version disclosure": ("divulgación de versión", "version disclosure"),
    "cookie": ("httponly", "secure flag", "cookies"),
}


def detect_program_type(project: dict) -> str:
    """Classify a project as 'vdp' (no monetary reward), 'bounty' or 'unknown'."""
    project = project or {}
    platform = str(project.get("platform") or "").lower().strip()
    text = " ".join(str(project.get(k) or "") for k in (
        "name", "description", "rules", "program_url", "platform")).lower()
    if any(h in text for h in VDP_HINTS):
        return "vdp"
    if platform in PAYOUT_TABLES and platform != "generic":
        return "bounty"
    if any(h in text for h in BOUNTY_HINTS):
        return "bounty"
    return "unknown"


def finding_priority(finding: dict) -> str:
    """Map a finding's CVSS score (or severity) to a P1–P5 priority tier."""
    finding = finding or {}
    sev = str(finding.get("severity") or "info").lower()
    if sev == "info":
        return "P5"
    score = finding.get("cvss")
    if score is None and finding.get("cvss_vector"):
        result = cvss.calculate(str(finding["cvss_vector"]))
        if result.get("valid"):
            score = result.get("score")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        if score >= 9.0:
            return "P1"
        if score >= 7.0:
            return "P2"
        if score >= 4.0:
            return "P3"
        if score > 0:
            return "P4"
        return "P5"
    return {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}.get(sev, "P5")


def payout_table(project: dict) -> list:
    """Orientation table of P1–P5 payout ranges for the project (0 when VDP)."""
    project = project or {}
    ptype = detect_program_type(project)
    platform = str(project.get("platform") or "").lower().strip()
    spec = PAYOUT_TABLES.get(platform) or PAYOUT_TABLES["generic"]
    rows = []
    for pr in PRIORITY_ORDER:
        lo, hi = (0, 0) if ptype == "vdp" else spec["ranges"][pr]
        rows.append({
            "priority": pr, "label": PRIORITY_LABELS[pr],
            "min": lo, "max": hi, "currency": spec["currency"],
        })
    return rows


def _asset_scope_state(finding: dict, project: dict) -> str:
    """'in', 'out' or '' — whether the finding's asset is in the declared scope."""
    asset = str((finding or {}).get("asset") or "").strip()
    if not asset:
        return ""
    project = project or {}
    in_scope = project.get("in_scope") or []
    out_scope = project.get("out_scope") or []
    others = [str(e.get("value") or "").lower().strip()
              for e in in_scope if isinstance(e, dict) and str(e.get("type") or "") not in NETWORK_SCOPE_TYPES]
    if any(v and v in asset.lower() for v in others):
        return "in"
    network = [e for e in in_scope if isinstance(e, dict) and str(e.get("type") or "") in NETWORK_SCOPE_TYPES]
    if not network:
        return ""
    verdict = scope.check_target(asset, in_scope, out_scope)
    if verdict["allowed"] or ("/" not in asset and scope.host_in_scope(asset, project)):
        return "in"
    if not scope.host_of(asset):
        return ""
    return "out"


def _excluded_by_rules(finding: dict, project: dict) -> bool:
    rules = str((project or {}).get("rules") or "").lower()
    if not any(k in rules for k in ("no reportar", "fuera de alcance", "not eligible", "out of scope")):
        return False
    text = f"{finding.get('title', '')} {finding.get('vuln_type', '')}".lower()
    for key, terms in RULE_EXCLUSION_TERMS.items():
        if key in text and any(t in rules for t in terms):
            return True
    return False


def submission_advice(finding: dict, project: dict) -> dict:
    """Recommend whether to submit a finding and estimate its payment tier/range.

    Heuristic and deterministic: works without LLM. Checks program modality
    (bounty vs VDP), asset scope, duplicate risk, severity/priority and
    program rules; returns ready-to-persist fields (Spanish notes).
    """
    finding = finding or {}
    project = project or {}
    ptype = detect_program_type(project)
    platform = str(project.get("platform") or "").lower().strip()
    spec = PAYOUT_TABLES.get(platform) or PAYOUT_TABLES["generic"]
    currency = spec["currency"]
    rows = payout_table(project)
    priority = finding_priority(finding)
    row = next((r for r in rows if r["priority"] == priority), rows[-1])
    lo, hi = row["min"], row["max"]
    sev = str(finding.get("severity") or "info").lower()
    text = f"{finding.get('title', '')} {finding.get('vuln_type', '')}".lower()
    notes = []
    worthy = "yes"

    if ptype == "vdp":
        worthy = "yes" if sev in ("critical", "high", "medium") else "maybe"
        notes.append(
            "Programa VDP (divulgación de vulnerabilidades): no paga recompensa económica (0). "
            "Merece la pena enviarlo por reputación, ranking, aprendizaje y cumplimiento del "
            "Safe Harbor, pero no esperes un pago."
        )
    elif ptype == "unknown":
        worthy = "maybe"
        notes.append(
            "El modelo del programa no está claro (¿bug bounty con recompensa o VDP?). Comprueba "
            "las reglas antes de enviar; la estimación asume un programa con recompensa."
        )
    else:
        notes.append(
            f"Programa con recompensa ({platform or 'genérico'}). Estimación orientativa para la "
            f"prioridad {priority}."
        )

    if sev == "info":
        worthy = "maybe" if ptype == "vdp" else "no"
        notes.append(
            "Severidad informativa (P5): normalmente no se acepta ni se paga. Envíalo solo si el "
            "programa lo pide expresamente o si puedes demostrar un impacto real que lo eleve."
        )
    elif any(t in text for t in SCANNER_TYPES) and sev == "low":
        if worthy == "yes":
            worthy = "maybe"
        notes.append(
            "Hallazgo típico de escáner o mejora de configuración: alto riesgo de duplicado o "
            "de ser marcado como informativo. Refuerza el impacto antes de enviarlo."
        )

    if _excluded_by_rules(finding, project) and sev in ("info", "low"):
        worthy = "no"
        notes.append(
            "Las reglas del programa excluyen expresamente este tipo de hallazgo (aparece en su "
            "lista de «fuera de alcance / no reportar»). No lo envíes."
        )

    dup_risk = str(finding.get("dup_risk") or "").lower()
    if dup_risk == "high":
        if worthy == "yes":
            worthy = "maybe"
        notes.append(
            f"Riesgo de duplicado alto ({finding.get('dup_score', '?')}/100): revisa hacktivity/"
            "known issues y aporta un impacto diferencial antes de enviarlo."
        )
    elif dup_risk == "low":
        notes.append("Riesgo de duplicado bajo: buen candidato para enviarlo cuanto antes.")

    asset_scope = _asset_scope_state(finding, project)
    if asset_scope == "out":
        worthy = "no"
        notes.append(
            "ATENCIÓN: el activo afectado no aparece en el scope autorizado (o está excluido). "
            "No lo envíes hasta confirmar que está dentro del alcance."
        )
    elif asset_scope == "in":
        notes.append("El activo afectado está dentro del scope autorizado declarado.")

    if worthy == "yes":
        notes.append(
            "Recomendación: envíalo siguiendo la guía detallada y adjunta las capturas que "
            "demuestran el impacto real."
        )
    elif worthy == "maybe":
        notes.append(
            "Recomendación: revísalo y refuérzalo antes de enviarlo; confirma impacto real y "
            "duplicados."
        )
    else:
        notes.append("Recomendación: no lo envíes tal cual.")

    if ptype != "vdp":
        notes.append(
            "Cifras solo orientativas, en la moneda indicada y basadas en rangos públicos "
            "habituales: el pago real depende del programa, su política de recompensas, el "
            "impacto demostrado y la decisión del triage. En programas privados o de alta "
            "criticidad puede ser muy superior."
        )

    return {
        "report_worthy": worthy,
        "priority": priority,
        "payout_min": int(lo),
        "payout_max": int(hi),
        "payout_currency": currency,
        "payout_notes": "\n\n".join(notes),
        "payout_table": rows,
        "program_type": ptype,
        "asset_scope": asset_scope,
    }


SUBMIT_SYSTEM = """Eres un triage lead de bug bounty (HackerOne/Bugcrowd/Intigriti/Secur0) y mentor.
Decide si MERECE LA PENA ENVIAR un hallazgo concreto de un programa autorizado y estima cuánto
podrían pagar por él. Ten en cuenta:
- Modalidad del programa: bug bounty con recompensa, VDP sin compensación económica o desconocida.
- Alcance: si el activo está dentro o fuera del scope declarado, jamás recomiendes enviar nada fuera de alcance.
- Reglas del programa: tipos fuera de alcance, hardening, informativos, buenas prácticas.
- Calidad y demostrabilidad del impacto real (no severidad inflada), tipo de vuln, CVSS, riesgo de duplicado.
- Prioridades tipo plataforma: P1 crítico (pago alto), P2 alto, P3 medio, P4 bajo, P5 informativo (normalmente 0).
- Los importes son ORIENTATIVOS y deben quedar dentro de los rangos de la tabla proporcionada para la
  prioridad elegida; si el programa es VDP, el pago es 0. No prometas pagos y no inventes vulnerabilidades.
Escribe en ESPAÑOL, claro y directo.
Devuelve SOLO JSON válido:
{"report_worthy": "yes|maybe|no",
 "priority": "P1|P2|P3|P4|P5",
 "payout_min": número entero,
 "payout_max": número entero,
 "currency": "USD|EUR",
 "notes": "por qué merece o no la pena enviarlo, qué mejorar antes y cuánto podrían pagar (orientativo)",
 "advice": "consejo concreto para maximizar la aceptación y el pago si se envía"}"""
