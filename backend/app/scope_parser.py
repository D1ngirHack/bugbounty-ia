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
- rules: resumen breve de reglas, prohibiciones y rate limits (en español)
Usa type: wildcard para *.dominio, domain para dominios, url para URLs, ip, cidr
u other para activos no-dominio (apps móviles, repositorios, binarios...).
No inventes activos. Si no hay exclusiones, out_scope = [].
Devuelve SOLO JSON:
{"in_scope":[{"type":"wildcard","value":"*.example.com","note":""}],
 "out_scope":[{"type":"domain","value":"admin.example.com","note":""}],
 "rules":"..."}"""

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
    return {"in_scope": clean_entries(in_items), "out_scope": clean_entries(out_items), "rules": ""}


async def parse_scope_text(text: str) -> dict:
    text = (text or "").strip()[:20000]
    if not text:
        return {"in_scope": [], "out_scope": [], "rules": "", "source": "empty"}
    if llm.is_configured():
        try:
            data = await llm.chat_json(
                PARSE_SYSTEM, f"TEXTO DEL SCOPE:\n{text}", max_tokens=3000,
            )
            result = {
                "in_scope": clean_entries(data.get("in_scope")),
                "out_scope": clean_entries(data.get("out_scope")),
                "rules": str(data.get("rules") or "").strip()[:4000],
                "source": "ai",
            }
            if result["in_scope"] or result["out_scope"]:
                return result
        except Exception:  # noqa: BLE001
            traceback.print_exc()
    result = heuristic_parse(text)
    result["source"] = "heuristic"
    return result
