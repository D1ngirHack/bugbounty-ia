"""Extract structured in-scope / out-of-scope assets from pasted scope text.

Works with the configured LLM when available (best for messy program pages) and
falls back to a deterministic parser so pasting a plain list still works offline.
Nothing is saved until the researcher reviews it in the scope editor.
"""
import ipaddress
import re
import traceback
from urllib.parse import urlparse

from . import llm, scope

PARSE_SYSTEM = """Eres un analista de programas de bug bounty (HackerOne, Bugcrowd, Intigriti, YesWeHack).
Recibes el texto pegado del scope de un programa. Extrae de forma literal y fiel:
- in_scope: activos permitidos (lo que SÍ entra)
- out_scope: activos excluidos (lo que NO entra)
- rules: resumen breve de reglas, prohibiciones, requisitos de identificación (email/User-Agent/cabeceras) y rate limits (en español)
- participation: requisitos de participación si aparecen literalmente en el texto; si no aparecen, déjalos vacíos o null:
  - email: patrón/alias de email para registrar cuentas (p. ej. [alias]@imnotahacker.com)
  - user_agent: User-Agent obligatorio (p. ej. Secur0-[username]-[user-agent])
  - headers: cabeceras HTTP obligatorias, una por línea con formato "Nombre: valor"
  - rate_limit: máximo de peticiones por segundo como entero, o null si no se indica un límite numérico
  - accounts: notas sobre cuentas/credenciales de prueba
Usa type: wildcard para *.dominio, domain para dominios, url para URLs, ip, cidr
u other para activos no-dominio (apps móviles, repositorios, binarios...).
No inventes activos ni valores. Si no hay exclusiones, out_scope = [].
Devuelve SOLO JSON:
{"in_scope":[{"type":"wildcard","value":"*.example.com","note":""}],
 "out_scope":[{"type":"domain","value":"admin.example.com","note":""}],
 "rules":"...",
 "participation":{"email":"","user_agent":"","headers":"","rate_limit":null,"accounts":""}}"""

# Requisitos de participación que suelen aparecer en la política del programa
# (Secur0, HackerOne, Bugcrowd...). Se extraen con expresiones regulares para
# que el resultado sea literal; la IA solo completa lo que no se detecte aquí.
PLATFORM_HINTS = {
    "secur0": ("secur0",),
    "hackerone": ("hackerone", "h1.com"),
    "bugcrowd": ("bugcrowd",),
    "intigriti": ("intigriti",),
    "yeswehack": ("yeswehack",),
    "synack": ("synack",),
}
EMAIL_RE = re.compile(r"(?<![\w@.\-])[A-Za-z0-9._%+\-\[\]]{1,80}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
BLOCKED_EMAIL_PREFIXES = (
    "incidencia", "soporte", "support", "contacto", "contact", "seguridad", "security",
    "info", "noreply", "no-reply", "admin", "abuse", "help", "hola", "privacidad",
    "privacy", "dpo", "prensa", "press", "legal", "alertas", "notificaciones",
)
UA_KEY_RE = re.compile(r"user[\s_-]*agent", re.I)
UA_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/\[\]{}()+-]{2,}")
UA_STOP = {
    "obligatorio", "obligatoria", "required", "require", "must", "debe", "deben", "ser",
    "usar", "use", "uses", "utiliza", "utilizar", "el", "la", "los", "las", "un", "una",
    "en", "cada", "todas", "todos", "peticion", "petición", "peticiones", "request",
    "requests", "para", "por", "con", "de", "del", "tu", "tus", "your", "the", "and",
    "y", "o", "al", "a", "que", "se", "es", "header", "headers", "cabecera", "cabeceras",
    "identificarte", "identificacion", "identificación", "ejemplo", "example", "como",
    "like", "valor", "value", "formato", "format", "tipo", "name", "nombre", "apodo",
    "todas", "cada", "una", "siempre", "always", "sent", "enviado", "enviar",
}
HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9-])(X-[A-Za-z0-9-]{1,60})\s*:\s*(\[[^\]\r\n]{1,80}\]|[^\s,;'\"`<>]{1,120})")
HEADER_CTX_RE = re.compile(
    r"cabecera|header|obligatori|requisit|required|must|debe|identific|particip|a[nñ]ad|añad|envi|inclu", re.I)
HEADER_PROHIBITED_RE = re.compile(
    r"prohib|no\s+(?:usar|enviar|incluir|a[nñ]adir)|not\s+allowed|forbidden|do\s+not", re.I)
RATE_UNIT_RE = re.compile(
    r"(?<![\d.])(\d{1,3})\s*(?:rps\b|req(?:uests?)?\s*/\s*s(?:ec)?\b|"
    r"requests?\s*(?:per|/)\s*(?:second|sec|s)\b|"
    r"peticiones?\s*(?:por|/)\s*(?:segundo|seg|s)\b)", re.I)
RATE_NAMED_RE = re.compile(
    r"(?:rate[\s-]*limit|l[ií]mite\s+(?:de\s+)?(?:peticiones|rate|requests))"
    r"\s*[:=]?\s*(?:de\s*)?(\d{1,3})(?:\s*(?:rps|req|peticiones?|requests?))?\b", re.I)
ACCOUNT_KEYWORDS = (
    "cuenta de prueba", "cuentas de prueba", "credencial", "test account", "test accounts",
    "registrar", "regístrate", "registrate", "sign up", "signup", "verificaci", "verification",
    "email verification", "correo de prueba", "cuentas propias", "dos cuentas", "cuenta a",
    "cuenta b", "crear cuenta", "create account",
)

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)
WILDCARD_RE = re.compile(r"(?<![\w.-])\*\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?![\w.-])", re.I)
CIDR_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}(?![\w.])")
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
DOMAIN_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])", re.I)
REPO_TOKEN_RE = re.compile(
    r"(?<![\w.-])(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:[/?#][^\s<>\"')\]]*)?", re.I)

OUT_HEADERS = (
    "out of scope", "out-of-scope", "outofscope", "fuera de scope", "fuera del scope",
    "no scope", "not in scope", "excluido", "excluded", "exclusions", "exclusiones",
)
IN_HEADERS = (
    "in scope", "in-scope", "inscope", "en scope", "dentro del scope", "dentro de scope",
    "incluido", "included", "eligible", "targets", "assets in scope", "activos en scope",
)
RULES_HEADERS = (
    "rules", "policy", "policies", "reglas", "política", "politica", "prohibited",
    "prohibiciones", "not allowed", "no permitido", "rate limit", "safe harbor",
)
OTHER_ASSET_RE = re.compile(
    r"^(android|ios|iphone|ipad|mobile|app|aplicaci[oó]n|source code|c[oó]digo fuente|"
    r"repo|repository|repositorio|binary|binario|hardware|smart ?tv|api\b.*other)", re.I)
REPO_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")

VALID_TYPES = ("domain", "wildcard", "url", "ip", "cidr", "other")


def _is_repo_url(value: str) -> bool:
    host = scope.host_of(value)
    if host not in REPO_HOSTS:
        return False
    path = urlparse(value).path.strip("/")
    # /org/repo (at least two non-empty path segments) — not the site root or a user page only
    return len([p for p in path.split("/") if p]) >= 2


def _norm_entry(value, etype="", note="") -> dict | None:
    value = str(value or "").strip().strip("`\"'")
    if not value or len(value) > 500:
        return None
    etype = str(etype or "").strip().lower()
    if etype not in VALID_TYPES:
        etype = ""
    if value.startswith("*."):
        etype = "wildcard"
    elif "://" in value:
        if _is_repo_url(value):
            etype = "other"
            note = note or "Repositorio de código: no autoriza escaneo de red"
        else:
            etype = "url"
    else:
        try:
            if "/" in value:
                ipaddress.ip_network(value, strict=False)
                etype = "cidr"
            else:
                ipaddress.ip_address(value)
                etype = "ip"
        except ValueError:
            if _is_repo_url("https://" + value):
                etype = "other"
                note = note or "Repositorio de código: no autoriza escaneo de red"
            elif scope.DOMAIN_RE.match(value.rstrip(".")):
                etype = etype if etype in ("domain", "wildcard") else "domain"
            elif not etype:
                etype = "other"
    return {"type": etype or "other", "value": value,
            "note": str(note or "").strip()[:300]}


def clean_entries(items) -> list:
    out, seen = [], set()
    for item in items or []:
        if isinstance(item, str):
            item = {"value": item}
        if not isinstance(item, dict):
            continue
        entry = _norm_entry(item.get("value"), item.get("type", ""), item.get("note", ""))
        if not entry:
            continue
        key = (entry["type"], entry["value"].lower())
        if key not in seen:
            seen.add(key)
            out.append(entry)
    return out


def _header_section(line: str):
    low = line.strip().lower().strip("#*•-: ")
    if not low or len(low) > 90:
        return None
    if any(rx.search(line) for rx in (URL_RE, WILDCARD_RE, CIDR_RE, IPV4_RE, DOMAIN_RE)):
        return None  # asset line, not a section header
    if any(k in low for k in OUT_HEADERS):
        return "out"
    if any(k in low for k in IN_HEADERS):
        return "in"
    if any(k in low for k in RULES_HEADERS):
        return "rules"
    return None


def _tokens_from_line(line: str) -> list:
    """Extract URL / wildcard / CIDR / IP / domain tokens from one line."""
    clean = re.sub(r"^\*\s+", "", line.strip())
    clean = re.sub(r"^[\-•\d.)\s]+", "", clean).strip()
    found, rest = [], clean

    def take(regex, etype, transform=None):
        nonlocal rest

        def repl(m):
            token = m.group(0).rstrip(".,;:)")
            if transform:
                token = transform(token)
            if token:
                found.append({"type": etype, "value": token, "note": ""})
            return " "

        rest = regex.sub(repl, rest)

    take(URL_RE, "url")
    take(REPO_TOKEN_RE, "other")  # bare repo path must not fall through to "github.com" as a domain
    take(WILDCARD_RE, "wildcard")
    take(CIDR_RE, "cidr")
    take(IPV4_RE, "ip")
    take(DOMAIN_RE, "domain")
    if not found and len(clean) <= 100 and OTHER_ASSET_RE.match(clean):
        found.append({"type": "other", "value": clean, "note": "Activo no-dominio: revisar tipo"})
    return found


def detect_platform(text: str) -> str:
    """Plataforma mencionada en el texto (secur0, hackerone, bugcrowd...)."""
    low = (text or "").lower()
    scores = {}
    for name, hints in PLATFORM_HINTS.items():
        score = sum(low.count(h) * (3 if ("." in h or h == "secur0") else 1) for h in hints)
        if score:
            scores[name] = score
    return max(scores, key=scores.get) if scores else ""


def _extract_email(text: str) -> str:
    best, best_score = "", 0
    for m in EMAIL_RE.finditer(text):
        addr = m.group(0).strip(".,;:)('\"`")
        if not addr or addr.count("@") != 1:
            continue
        local, _, domain = addr.partition("@")
        low_local = local.lower()
        if any(low_local.startswith(p) for p in BLOCKED_EMAIL_PREFIXES):
            continue
        if domain.lower() in ("incibe-cert.es",):
            continue
        ctx = text[max(0, m.start() - 120):min(len(text), m.end() + 120)].lower()
        score = 0
        if "[" in local:
            score += 5
        if "+" in local:
            score += 2
        if any(k in ctx for k in ("alias", "correo", "email", "e-mail")):
            score += 2
        if any(k in ctx for k in ("registr", "cuenta", "identific", "usar", "use ", "crear")):
            score += 1
        if any(k in ctx for k in ("incidencia", "soporte", "contacto", "seguridad", "divulgaci")):
            score -= 3
        if score > best_score:
            best, best_score = addr, score
    return best


def _extract_user_agent(text: str) -> str:
    for km in UA_KEY_RE.finditer(text):
        rest = text[km.end():km.end() + 140]
        chunk = re.split(r"[\r\n]|\.\s|;\s", rest, maxsplit=1)[0]
        for tm in UA_TOKEN_RE.finditer(chunk):
            tok = tm.group(0).strip(".,;:)")
            low = tok.lower()
            if low in UA_STOP or len(tok) < 4 or len(tok) > 200:
                continue
            if (any(c in tok for c in "-_/[]") or any(c.isdigit() for c in tok)
                    or (tok[0].isupper() and any(c.isupper() for c in tok[1:]))):
                return tok
    return ""


def _extract_headers(text: str) -> str:
    found = {}
    for m in HEADER_RE.finditer(text):
        name, value = m.group(1).strip(), m.group(2).strip().rstrip(".,;:)")
        if not name or not value:
            continue
        ctx = text[max(0, m.start() - 100):min(len(text), m.end() + 40)]
        if HEADER_PROHIBITED_RE.search(ctx):
            continue
        if "[" not in value and not HEADER_CTX_RE.search(ctx):
            continue
        found.setdefault(name.lower(), (name, value))
    return "\n".join(f"{name}: {value}" for name, value in found.values())


def _extract_rate_limit(text: str):
    values = []
    for rx in (RATE_UNIT_RE, RATE_NAMED_RE):
        for m in rx.finditer(text or ""):
            try:
                n = int(m.group(1))
            except (TypeError, ValueError):
                continue
            if 1 <= n <= 500:
                values.append(n)
    return min(values) if values else None


def _extract_accounts_note(text: str) -> str:
    picked = []
    for raw in re.split(r"(?<=[.!?])\s+|\n+", text or ""):
        line = re.sub(r"^\s*[-*•#\d.)]+\s*", "", raw).strip()
        if len(line) < 8:
            continue
        low = line.lower()
        if any(k in low for k in ACCOUNT_KEYWORDS):
            picked.append(line[:600])
            if len(picked) >= 2:
                break
    return " ".join(picked)[:700]


def extract_participation(text: str) -> dict:
    """Extrae los requisitos de participación (email, User-Agent, cabeceras...)."""
    text = text or ""
    return {
        "email": _extract_email(text),
        "user_agent": _extract_user_agent(text),
        "headers": _extract_headers(text),
        "rate_limit": _extract_rate_limit(text),
        "accounts": _extract_accounts_note(text),
    }


def _clean_ai_participation(raw) -> dict:
    out = {"email": "", "user_agent": "", "headers": "", "rate_limit": None, "accounts": ""}
    if not isinstance(raw, dict):
        return out
    for key, limit in (("email", 200), ("user_agent", 500), ("accounts", 700)):
        value = raw.get(key)
        if isinstance(value, str) and ("@" in value if key == "email" else True):
            out[key] = value.strip()[:limit]
    headers = raw.get("headers")
    if isinstance(headers, list):
        headers = "\n".join(str(x).strip() for x in headers if str(x).strip())
    if isinstance(headers, str):
        out["headers"] = headers.strip()[:4000]
    rl = raw.get("rate_limit")
    if rl is not None and str(rl).strip().lower() not in ("", "none", "null", "n/a"):
        try:
            n = int(rl)
            if 1 <= n <= 500:
                out["rate_limit"] = n
        except (TypeError, ValueError):
            pass
    return out


def heuristic_parse(text: str) -> dict:
    in_items, out_items = [], []
    section = "in"
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        header = _header_section(line)
        if header:
            section = header
            continue
        if section == "rules":
            continue
        low = line.lower()
        if any(k in low for k in ("out of scope", "excluded", "excluido", "fuera de scope",
                                  "not in scope", "do not test", "no testear", "prohibited",
                                  "prohibido")):
            out_items.extend(_tokens_from_line(line))
            continue
        (in_items if section == "in" else out_items).extend(_tokens_from_line(line))
    return {"in_scope": clean_entries(in_items), "out_scope": clean_entries(out_items), "rules": "",
            "participation": extract_participation(text), "platform": detect_platform(text)}


async def parse_scope_text(text: str) -> dict:
    text = (text or "").strip()[:20000]
    if not text:
        return {"in_scope": [], "out_scope": [], "rules": "", "source": "empty",
                "participation": extract_participation(""), "platform": ""}
    base_part = extract_participation(text)
    platform = detect_platform(text)
    if llm.is_configured():
        try:
            data = await llm.chat_json(
                PARSE_SYSTEM, f"TEXTO DEL SCOPE:\n{text}", max_tokens=3500,
            )
            ai_part = _clean_ai_participation(data.get("participation"))
            merged = dict(ai_part)
            for key in ("email", "user_agent", "headers", "accounts"):
                if base_part.get(key):
                    merged[key] = base_part[key]
            if base_part.get("rate_limit") is not None:
                merged["rate_limit"] = base_part["rate_limit"]
            if not platform:
                candidate = str(data.get("platform") or "").strip().lower()
                platform = candidate if candidate in llm.KNOWN_PLATFORMS else ""
            result = {
                "in_scope": clean_entries(data.get("in_scope")),
                "out_scope": clean_entries(data.get("out_scope")),
                "rules": str(data.get("rules") or "").strip()[:4000],
                "source": "ai",
                "participation": merged,
                "platform": platform,
            }
            if result["in_scope"] or result["out_scope"]:
                return result
        except Exception:  # noqa: BLE001
            traceback.print_exc()
    result = heuristic_parse(text)
    result["source"] = "heuristic"
    return result
