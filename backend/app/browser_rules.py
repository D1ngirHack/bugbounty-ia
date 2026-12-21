"""Pure rules for the browser: what is free, what needs permission, what is never done.

Recognising a payment or a deletion is not infallible. That is why everything that sends
something needs permission anyway.
"""
import base64
import html
import json
import re
import unicodedata
from email import message_from_bytes
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlsplit

HIDDEN = "••••••••"
MAX_FIELDS, MAX_VALUE, MAX_BODY_SHOWN = 10, 200, 20000

DELETE = {"delete", "destroy", "remove", "erase", "purge", "wipe", "unregister", "terminate",
          "eliminar", "elimina", "borrar", "borra", "suprimir", "quitar"}
PAY = {"pay", "buy", "purchase", "checkout", "donate", "withdraw", "refund", "payout",
       "pagar", "paga", "comprar", "compra", "donar", "retirar", "reembolsar"}
PHRASES = ("placeorder", "submitorder", "confirmorder", "closeaccount", "deactivateaccount", "sendmoney",
           "realizarpedido", "tramitarpedido", "finalizarcompra", "confirmarpedido", "cerrarcuenta",
           "darsedebaja", "darmedebaja", "enviardinero")
# A POST to a collection of payments creates one.
PAYMENT_ENDPOINTS = {"payment", "payments", "charge", "charges", "pago", "pagos"}
CARD_FIELDS = ("cardnumber", "cardno", "ccnumber", "cvv", "cvc", "iban", "numerotarjeta")
CHANGES = DELETE | PAY | {
    "logout", "signout", "logoff", "add", "create", "update", "set", "enable", "disable", "confirm", "verify",
    "activate", "deactivate", "approve", "reject", "accept", "cancel", "send", "submit", "subscribe", "unsubscribe",
    "reset", "revoke", "invite", "follow", "unfollow", "like", "vote", "cerrar", "salir", "anadir", "agregar", "crear",
    "actualizar", "activar", "desactivar", "confirmar", "verificar", "aprobar", "rechazar", "aceptar", "cancelar",
    "enviar", "suscribir", "votar"}
ACTION_KEYS = {"action", "accion", "do", "op", "operation", "cmd", "command", "method", "intent", "task", "event"}
ABOUT = {"how", "como", "what", "que", "why", "help", "ayuda", "ver", "view", "about", "sobre", "learn", "when", "cuando"}
SECRET_NAMES = ("pass", "pwd", "clave", "contrasena", "secret", "token", "pin", "cvv", "cvc", "otp", "apikey",
                "authorization")
STATIC = re.compile(r"\.(?:svg|png|jpe?g|gif|webp|ico|css|js|mjs|map|woff2?|ttf|pdf)$", re.I)
ID = re.compile(r"^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{12,}|(?=[^/]*\d)[\w~-]{16,})$", re.I)


def _plain(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c))


def _words(text: str) -> list:
    """Words of a path, a name or a label: «deleteUser», «delete-user» and «Delete user» are alike."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", _plain(str(text)))
    return re.findall(r"[a-z0-9]+", spaced.lower())


def _forbidden(text: str) -> bool:
    words = _words(text)
    joined = "".join(words)
    return bool(set(words) & (DELETE | PAY)) or any(p in joined for p in PHRASES)


def _changes(text: str) -> bool:
    words = _words(text)
    pairs = {a + b for a, b in zip(words, words[1:])}
    return bool((set(words) | pairs) & CHANGES) or _forbidden(text)


def _path(url: str) -> str:
    path = urlsplit(url).path
    for _ in range(3):
        path = unquote(path)
    return path


def _flatten(value, prefix="") -> list:
    if isinstance(value, dict):
        return [f for k, v in value.items() for f in _flatten(v, f"{prefix}.{k}" if prefix else str(k))]
    if isinstance(value, list) and any(isinstance(v, (dict, list)) for v in value):
        return [f for i, v in enumerate(value) for f in _flatten(v, f"{prefix}.{i}" if prefix else str(i))]
    return [(prefix, value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))]


def _multipart(body: str) -> list:
    boundary = body.split("\r\n", 1)[0][2:].strip()
    raw = f'Content-Type: multipart/form-data; boundary="{boundary}"\r\n\r\n{body}'.encode(errors="replace")
    out = []
    for part in message_from_bytes(raw).walk():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        data = part.get_payload(decode=True) or b""
        file = part.get_filename()
        out.append((str(name), f"fichero «{file}»" if file else data.decode(errors="replace")))
    return out


def _fields(body: str) -> list:
    """(name, value) pairs of a form, JSON or multipart body; [] when it cannot be read."""
    text = (body or "").strip()
    if not text:
        return []
    if text[0] in "{[":
        try:
            return _flatten(json.loads(text))
        except (ValueError, RecursionError):
            return []
    if text.startswith("--") and "content-disposition" in text[:1000].lower():
        return _multipart(text)
    if "=" in text and text.isprintable():
        return parse_qsl(text, keep_blank_values=True)
    return []


def _graphql(fields: list) -> list:
    """Names of what a GraphQL request runs, or []."""
    out = []
    for name, value in fields:
        if name.split(".")[-1] == "query" and "{" in value:
            head, _, rest = value.partition("{")
            kind = "mutation" if "mutation" in value else "query"
            out += [kind, *re.findall(r"\w+", head)[1:2], *re.findall(r"(\w+)\s*(?:\(|\{|$|\s)", rest)[:20]]
        elif name.split(".")[-1] == "operationName":
            out.append(value)
    return out


def _actions(fields: list) -> list:
    return [v for k, v in fields if (_words(k) or [""])[-1] in ACTION_KEYS]


def decide(method: str, url: str, body: str = "", websocket: bool = False, override: str = "") -> str:
    """"free", "ask" or "never"."""
    method = method.upper()
    path = _path(url)
    segments = [s for s in path.split("/") if s]
    if "DELETE" in (method, override.upper().strip()):
        return "never"
    if method in ("GET", "HEAD", "OPTIONS"):
        if websocket:
            return "ask"
        if any(set(_words(s)) and set(_words(s)) <= DELETE for s in segments):
            return "never"
        if any(_changes(s) for s in segments if not STATIC.search(s)):
            return "ask"
        query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        return "ask" if _actions(query) or any(_changes(k) for k, _ in query) else "free"
    fields = _fields(body)
    names = ["".join(_words(k)) for k, _ in fields]
    if any(_forbidden(s) for s in segments) or (segments and segments[-1].lower() in PAYMENT_ENDPOINTS) \
            or any(_forbidden(v) for v in _actions(fields + parse_qsl(urlsplit(url).query))) \
            or any(_forbidden(n) for n in _graphql(fields)) \
            or any(n.endswith(CARD_FIELDS) for n in names):
        return "never"
    return "ask"


def never_label(text: str) -> bool:
    """A button or link that pays or deletes."""
    words = _words(text)
    return bool(words) and words[0] not in ABOUT and _forbidden(text)


def pattern(method: str, url: str, body: str = "") -> str:
    """The kind of request a permission for the whole session covers."""
    parts = urlsplit(url)
    path = "/".join("{id}" if ID.match(s) else s for s in _path(url).split("/"))
    fields = _fields(body)
    extra = _graphql(fields) + _actions(fields + parse_qsl(parts.query))
    return " ".join([method.upper(), f"{parts.scheme}://{parts.netloc}{path}", *extra])[:500]


def _size(n: int) -> str:
    return f"{n / 1_000_000:.1f} MB" if n >= 1_000_000 else f"{n / 1000:.1f} KB" if n >= 1000 else f"{n} bytes"


def summary(request: dict, secrets: list) -> dict:
    """What the person sees before allowing it: short, readable and without passwords."""
    body, total = request.get("body") or "", request.get("size") or 0
    fields = _fields(body)
    known = [s for s in secrets if s]
    out = []
    for name, value in fields[:MAX_FIELDS]:
        joined = "".join(_words(name))
        hidden = any(s in joined for s in SECRET_NAMES) or any(s in value for s in known)
        out.append({"name": name[:60], "value": HIDDEN if hidden else
                    value if len(value) <= MAX_VALUE else value[:MAX_VALUE] + "…"})
    notes = []
    if len(fields) > MAX_FIELDS:
        notes.append(f"Hay {len(fields) - MAX_FIELDS} campos más.")
    if body and not fields:
        notes.append(f"No se puede mostrar el contenido ({request.get('content_type') or 'tipo desconocido'}).")
    if total > MAX_BODY_SHOWN:
        notes.append(f"Envía {_size(total)} en total.")
    if request.get("websocket"):
        notes.append("Abre una conexión permanente: por ella la página puede enviar datos sin volver a preguntar.")
    return {"method": request["method"], "url": redact(request["url"], known)[:300], "fields": out,
            "note": " ".join(notes)}


def redact(text: str, secrets: list) -> str:
    """Hide passwords, cookies and tokens before saving or showing anything."""
    for secret in secrets:
        if not secret or len(secret) < 4:
            continue
        dumped = json.dumps(secret)[1:-1]
        forms = {secret, quote(secret), quote(secret, safe=""), quote_plus(secret), dumped, dumped.replace("/", "\\/"),
                 json.dumps(secret, ensure_ascii=False)[1:-1], html.escape(secret),
                 base64.b64encode(secret.encode()).decode()}
        for form in sorted(forms, key=len, reverse=True):
            text = re.sub(re.escape(form), HIDDEN, text, flags=re.I if "%" in form else 0)
    text = re.sub(r"(?im)^((?:set-)?cookie|(?:proxy-)?authorization|x-[\w-]*token)(\s*:\s*).+$", rf"\1\2{HIDDEN}", text)
    text = re.sub(r"\beyJ[\w-]{5,}\.[\w-]+\.[\w-]*", HIDDEN, text)
    return re.sub(r'(?i)("[\w-]*(?:token|session_?id|api_?key|password)"\s*:\s*")[^"]{4,}"', rf'\1{HIDDEN}"', text)
