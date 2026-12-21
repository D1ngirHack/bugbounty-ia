"""Scope engine: strict in-scope / out-of-scope enforcement.

Every target the AI wants to touch is validated here BEFORE execution.
Out-of-scope always wins over in-scope.
"""
import ipaddress
import re
from urllib.parse import urlparse

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def host_of(value: str) -> str:
    """Extract a hostname from a URL, wildcard pattern or bare domain/IP."""
    value = (value or "").strip().lower().rstrip(".")
    if "://" in value:
        value = urlparse(value).hostname or ""
    if value.startswith("*."):
        value = value[2:]
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if "/" in value:
        value = value.split("/", 1)[0]
    if ":" in value:
        try:
            return str(ipaddress.ip_address(value))  # bare IPv6 literal
        except ValueError:
            value = value.split(":", 1)[0]  # host:port
    return value


def _entry_matches(entry: dict, target_host: str) -> bool:
    etype = (entry.get("type") or "domain").lower()
    raw = (entry.get("value") or "").strip().lower()
    if not raw:
        return False
    if etype == "wildcard" or raw.startswith("*."):
        base = host_of(raw)
        return target_host == base or target_host.endswith("." + base)
    if etype == "cidr":
        try:
            return ipaddress.ip_address(target_host) in ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return False
    if etype == "ip":
        return target_host == raw
    if etype in ("domain", "url"):
        return target_host == host_of(raw)
    # 'other' (mobile apps, source repos, hardware...) is not a network target:
    # it never authorizes scanning a host (e.g. a GitHub repo does not allow scanning github.com).
    return False


def check_target(target: str, in_scope: list, out_scope: list) -> dict:
    """Return {allowed, reason, host} for a target against project scope."""
    host = host_of(target)
    if not host:
        return {"allowed": False, "reason": "Target vacío o no interpretable.", "host": ""}
    for entry in out_scope or []:
        if _entry_matches(entry, host):
            return {
                "allowed": False,
                "reason": f"'{host}' coincide con una exclusión del scope ({entry.get('value')}).",
                "host": host,
            }
    for entry in in_scope or []:
        if _entry_matches(entry, host):
            return {"allowed": True, "reason": f"'{host}' está dentro del scope ({entry.get('value')}).", "host": host}
    return {"allowed": False, "reason": f"'{host}' no aparece en los activos in-scope del programa.", "host": host}


def is_in_scope(target: str, project: dict) -> bool:
    return check_target(target, project.get("in_scope", []), project.get("out_scope", []))["allowed"]


URL_TOKEN_RE = re.compile(r"^https?://", re.I)
SHELL_META = (";", "&&", "||", "|", "`", "$(", ">", "<")


def extract_hosts_from_argv(argv: list) -> list:
    """Best-effort extraction of network targets from command arguments.

    Skips flags, filesystem paths and wordlist arguments so that only real
    network targets are scope-checked.
    """
    hosts = []
    for tok in argv[1:]:
        if tok.startswith("-"):
            continue
        if URL_TOKEN_RE.match(tok):
            h = host_of(tok)
            if h:
                hosts.append(h)
            continue
        # CIDR ranges are network targets, not filesystem paths
        if "/" in tok:
            try:
                ipaddress.ip_network(tok, strict=False)
                hosts.append(host_of(tok))
                continue
            except ValueError:
                pass
        # filesystem paths / wordlists are not targets
        if "/" in tok or tok.startswith("~") or tok.startswith("."):
            continue
        try:
            hosts.append(str(ipaddress.ip_address(tok)))  # IPv4 / IPv6 literal
            continue
        except ValueError:
            pass
        if DOMAIN_RE.match(tok) or IPV4_RE.match(tok):
            hosts.append(tok.lower())
    return hosts


def validate_command(argv: list, project: dict) -> dict:
    """Validate every network target inside a command against the scope."""
    joined = " ".join(argv)
    for meta in SHELL_META:
        if meta in joined:
            return {"allowed": False, "reason": f"Metacarácter de shell no permitido: {meta}"}
    hosts = extract_hosts_from_argv(argv)
    if not hosts:
        return {"allowed": False, "reason": "No se pudo identificar ningún objetivo de red en el comando."}
    for h in hosts:
        res = check_target(h, project.get("in_scope", []), project.get("out_scope", []))
        if not res["allowed"]:
            return res
    return {"allowed": True, "reason": "Todos los objetivos del comando están in-scope.", "host": hosts[0]}
