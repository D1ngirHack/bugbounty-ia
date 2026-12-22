"""Scope engine: strict in-scope / out-of-scope enforcement.

Every target the app wants to touch is validated here BEFORE execution.
Out-of-scope always wins. Anything ambiguous is rejected.
"""
import ipaddress
import re
from urllib.parse import unquote, urlparse, urlsplit

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]*[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]*[a-zA-Z0-9]$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DEFAULT_PORTS = {"http": 80, "https": 443}
NETWORK_TYPES = ("domain", "wildcard", "url", "ip", "cidr")


def host_of(value: str) -> str:
    """Extract a hostname from a URL, wildcard pattern or bare domain/IP (display only)."""
    value = (value or "").strip().lower().rstrip(".")
    if "://" in value:
        try:
            value = urlparse(value).hostname or ""
        except ValueError:
            return ""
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
    return value.rstrip(".")


def _host_port(host: str, port) -> str:
    host = f"[{host}]" if ":" in host else host
    return f"{host}:{port}" if port else host


def external_key(value: str) -> str:
    """How an outside host the person allows is stored: «host» (any port) or «host:port». '' if invalid."""
    value = (value or "").strip()
    try:
        parts = urlsplit(value if "//" in value else "//" + value)
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:
        return ""
    if not host or not re.fullmatch(r"[a-z0-9._:-]+", host) or value.endswith(":"):
        return ""
    return _host_port(host, port)


def external_match(url: str, allowed: list) -> bool:
    """Whether a request goes to one of the outside hosts allowed with external_key()."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port or {"https": 443, "wss": 443, "http": 80, "ws": 80}.get(parts.scheme)
    except ValueError:
        return False
    return bool(host) and (_host_port(host, None) in allowed or _host_port(host, port) in allowed)


# --------------------------------------------------------------------- parsing
def normalize_path(path: str):
    """Canonical path, or None when servers could read it in different ways."""
    path = path or "/"
    for _ in range(3):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    else:
        if unquote(path) != path:
            return None
    if "\\" in path or "..;" in path or any(ord(c) < 32 for c in path):
        return None
    out = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    return "/" + "/".join(out)


def parse_target(value: str):
    """Strictly parse a target. Returns None if it cannot be understood without doubt.

    {host, net, port, path, scheme}: `net` for IPs and ranges; `path` only for URLs.
    """
    raw = (value or "").strip()
    if not raw or re.search(r"[\s\\\x00-\x1f\x7f]", raw):
        return None
    scheme = path = port = None
    if "://" not in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            return {"host": str(net.network_address) if net.num_addresses == 1 else str(net),
                    "net": net, "port": None, "path": None, "scheme": None}
        except ValueError:
            pass
    has_scheme = "://" in raw
    try:
        parts = urlsplit(raw if has_scheme else "//" + raw)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return None
    if "@" in parts.netloc:
        return None
    if has_scheme:
        scheme = parts.scheme.lower()
        if scheme not in DEFAULT_PORTS:
            return None
        port = port or DEFAULT_PORTS[scheme]
    if has_scheme or parts.path or parts.query:
        path = normalize_path(parts.path)
        if path is None:
            return None
    host = host.lower().rstrip(".")
    try:
        host = host.encode("idna").decode() if not host.isascii() else host
    except UnicodeError:
        return None
    net = None
    try:
        net = ipaddress.ip_network(ipaddress.ip_address(host))
        host = str(net.network_address)
    except ValueError:
        if not DOMAIN_RE.match(host):
            return None
    return {"host": host, "net": net, "port": port, "path": path, "scheme": scheme}


def _glob(pattern: str, any_chars: str) -> str:
    return any_chars.join(re.escape(p) for p in pattern.split("*"))


def _parse_entry(entry: dict):
    """Turn a scope entry into a matcher dict, or None when it is not enforceable."""
    etype = (entry.get("type") or "domain").lower()
    raw = (entry.get("value") or "").strip()
    if not raw or etype not in NETWORK_TYPES:
        return None
    out = {"raw": raw, "net": None, "host_re": None, "port": None, "scheme": None, "path": "/"}
    if etype in ("cidr", "ip") or IPV4_RE.match(raw) or "/" in raw or ":" in raw:
        try:
            out["net"] = ipaddress.ip_network(raw, strict=False)
            return out
        except ValueError:
            if etype == "cidr":
                return None
    try:
        parts = urlsplit(raw if "://" in raw else "//" + raw)
        host, out["port"] = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:
        return None
    if "://" in raw:
        out["scheme"] = parts.scheme.lower()
        if out["scheme"] not in DEFAULT_PORTS:
            return None
        out["port"] = out["port"] or DEFAULT_PORTS[out["scheme"]]
    path = parts.path
    while path.endswith("*"):
        path = path[:-1]
    path = normalize_path(path)
    if path is None:
        return None
    out["path"] = path
    try:
        host = host.encode("idna").decode() if not host.isascii() else host
    except UnicodeError:
        return None
    wildcard = etype == "wildcard" or host.startswith("*.")
    base = host[2:] if host.startswith("*.") else host
    try:
        out["net"] = ipaddress.ip_network(ipaddress.ip_address(base))
        return out
    except ValueError:
        pass
    if not DOMAIN_RE.match(base.replace("*", "a")):
        return None
    # `*` inside a label (dev-*.example.com) matches within that label only.
    body = _glob(base, "[a-z0-9_-]*")
    # A wildcard also covers its root domain, as the Scope tab documents.
    if wildcard and "*" not in base:
        body = r"(?:[a-z0-9_-]+\.)*" + body
    out["host_re"] = re.compile(body + r"\Z")
    return out


def _host_matches(e: dict, t: dict) -> bool:
    if e["net"] is not None:
        return (t["net"] is not None and t["net"].version == e["net"].version
                and t["net"].subnet_of(e["net"]))
    return t["net"] is None and bool(e["host_re"].match(t["host"]))


def _under(path: str, prefix: str, ignore_case: bool = False) -> bool:
    flags = re.I if ignore_case else 0
    base = prefix.rstrip("/")
    return bool(re.match(_glob(base, "[^/]*") + r"(?:/|\Z)", path, flags))


# --------------------------------------------------------------------- verdicts
def check_target(target: str, in_scope: list, out_scope: list, ports: list = None) -> dict:
    """Return {allowed, reason, host, excluded_nets, excluded_paths, path_limited, port_limited}.

    `ports`: (low, high) ranges that will be contacted when the target itself has no port.
    """
    res = {"allowed": False, "reason": "", "host": "", "excluded_nets": [], "excluded_paths": [],
           "path_limited": False, "path_prefixes": [], "port_limited": False}
    t = parse_target(target)
    if t is None:
        res["reason"] = f"El objetivo «{(target or '')[:120]}» está vacío o no se puede interpretar sin dudas."
        return res
    label = res["host"] = t["host"]
    ranges = [(t["port"], t["port"])] if t["port"] else list(ports or [])
    for entry in out_scope or []:
        e = _parse_entry(entry)
        if e is None:
            continue
        excluded = f"«{label}» coincide con una exclusión del scope ({e['raw']})."
        if e["net"] is not None and t["net"] is not None and e["net"].version == t["net"].version \
                and e["net"] != t["net"] and e["net"].subnet_of(t["net"]):
            res["excluded_nets"].append(str(e["net"].network_address) if e["net"].num_addresses == 1 else str(e["net"]))
            continue
        if not _host_matches(e, t):
            continue
        # http and https on their default ports are the same site for exclusions.
        blocked_ports = {80, 443} if e["port"] in (80, 443) and e["scheme"] else {e["port"]}
        if e["port"] and ranges and not any(lo <= p <= hi for lo, hi in ranges for p in blocked_ports):
            continue
        if e["path"] == "/":
            res["reason"] = excluded
            return res
        if t["path"] is not None and _under(t["path"], e["path"], ignore_case=True):
            res["reason"] = excluded
            return res
        res["excluded_paths"].append(e["path"])
    matches, hint = [], ""
    for entry in in_scope or []:
        e = _parse_entry(entry)
        if e is None:
            continue
        if not _host_matches(e, t):
            if e["net"] is not None and t["net"] is not None and e["net"].version == t["net"].version \
                    and e["net"].subnet_of(t["net"]):
                hint = f"«{label}» es mayor que lo autorizado ({e['raw']})."
        elif e["port"] and not (ranges and all(lo == hi == e["port"] for lo, hi in ranges)):
            hint = hint or f"En «{label}» solo está autorizado {e['raw']} (puerto {e['port']})."
        elif e["scheme"] and t["scheme"] and e["scheme"] != t["scheme"]:
            hint = hint or f"En «{label}» solo está autorizado {e['raw']}."
        elif e["path"] != "/" and (t["path"] is None or not _under(t["path"], e["path"])):
            hint = hint or f"En «{label}» solo está autorizada la ruta {e['path']} ({e['raw']})."
        else:
            matches.append(e)
    if not matches:
        if not hint:
            raw_target = (target or "").strip().lower()
            for entry in in_scope or []:
                etype = (entry.get("type") or "").lower()
                raw = (entry.get("value") or "").strip()
                if not raw or etype in NETWORK_TYPES:
                    continue
                if (host_of(raw) and host_of(raw) == label) or raw.lower() in raw_target \
                        or raw_target.rstrip("/") in raw.lower():
                    hint = (f"«{label}» figura como Otro activo ({raw[:90]}): está en el programa "
                            "pero no autoriza escaneo de red (revisión manual/código).")
                    break
        res["reason"] = hint or f"«{label}» no aparece en los activos in-scope del programa."
        return res
    whole = [e for e in matches if e["path"] == "/"]
    res["port_limited"] = all(e["port"] for e in whole or matches)
    if not whole:
        res["path_limited"] = True
        res["path_prefixes"] = [e["path"] for e in matches]
    res["allowed"] = True
    res["reason"] = f"«{label}» está dentro del scope ({matches[0]['raw']})."
    return res


def not_excluded(url: str, out_scope: list) -> bool:
    """True when the URL is valid and no exclusion covers it, whether or not it is in scope."""
    t = parse_target(url)
    if t is None:
        return False
    entry = {"type": "ip" if t["net"] is not None else "domain", "value": t["host"]}
    return check_target(url, [entry], out_scope)["allowed"]


def is_in_scope(target: str, project: dict) -> bool:
    return check_target(target, project.get("in_scope", []), project.get("out_scope", []))["allowed"]


def host_in_scope(target: str, project: dict) -> bool:
    """True if any part of that host is authorized. For labelling only, never to send traffic."""
    t = parse_target(host_of(target))
    if t is None:
        return False

    def matches(entries, whole_only):
        for entry in entries or []:
            e = _parse_entry(entry)
            if e and _host_matches(e, t) and not (whole_only and (e["path"] != "/" or e["port"])):
                return True
        return False
    return matches(project.get("in_scope"), False) and not matches(project.get("out_scope"), True)


def scope_warnings(project: dict) -> list:
    """Things the person should know about how their scope will be enforced."""
    out = []
    for entry in project.get("in_scope") or []:
        e = _parse_entry(entry)
        if e and e["path"] != "/":
            out.append(f"{e['raw']}: solo autoriza la ruta {e['path']} y lo que cuelga de ella. "
                       "Si el programa autoriza toda la web, quita la ruta.")
        elif e is None and (entry.get("type") or "domain") in NETWORK_TYPES and (entry.get("value") or "").strip():
            out.append(f"«{entry['value']}» no se entiende como objetivo de red, así que no autoriza nada.")
    for entry in project.get("out_scope") or []:
        if _parse_entry(entry) is None and (entry.get("value") or "").strip():
            out.append(f"La exclusión «{entry['value']}» no se puede aplicar automáticamente. "
                       "Escríbela como dominio, URL, IP o rango, o respétala tú a mano.")
    return out


# --------------------------------------------------------------------- argv helper
def extract_hosts_from_argv(argv: list) -> list:
    """Hosts that appear in a command. Used to know what was already tested, not to authorize."""
    hosts = []
    for tok in argv[1:]:
        for part in re.split(r"[=,]", tok) if tok.startswith("-") else tok.split(","):
            t = parse_target(part) if ("." in part or ":" in part) else None
            if t and not (t["scheme"] is None and "/" in part and t["net"] is None):
                hosts.append(host_of(part) if t["net"] is not None and "/" in part else t["host"])
    return hosts
