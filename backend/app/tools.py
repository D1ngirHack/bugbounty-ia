"""Registry of supported security tools + built-in methodology templates.

The built-in plan is used when no LLM is configured, so the app is fully
functional out of the box. On Kali Linux most of these tools are preinstalled.
Entries may define `binary` when the registry key differs from the executable.
"""
import os
import shutil
import subprocess
from pathlib import Path

from . import scope

SECLISTS_DIRS = (Path("/usr/share/seclists"), Path.home() / ".local" / "share" / "seclists")


def seclists_dir() -> str:
    """First SecLists install that has the common web-content wordlist."""
    for base in SECLISTS_DIRS:
        if (base / "Discovery" / "Web-Content" / "common.txt").exists():
            return str(base)
    return str(SECLISTS_DIRS[0])


def resolve_paths(text: str) -> str:
    """Replace {seclists} with a real wordlist directory (system or user install)."""
    return (text or "").replace("{seclists}", seclists_dir())


def seclists_installed() -> bool:
    """True si SecLists está instalada con la wordlist web-content común."""
    return any((base / "Discovery" / "Web-Content" / "common.txt").exists() for base in SECLISTS_DIRS)

# name -> metadata. `install` explains how to get the tool on each platform.
# `binaries` lists candidate executables in priority order (e.g. on Kali the
# ProjectDiscovery HTTP prober is `httpx-toolkit`, while a Go install is `httpx`).
TOOLS = {
    "subfinder": {
        "phase": "recon",
        "desc": "Descubrimiento pasivo de subdominios (ProjectDiscovery).",
        "install": "Kali: apt install subfinder | Go: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "template": "subfinder -d {domain} -silent",
        "purpose": "Enumerar subdominios del dominio objetivo para ampliar la superficie de ataque.",
    },
    "amass": {
        "phase": "recon",
        "desc": "Enumeración exhaustiva de subdominios (pasiva).",
        "install": "Kali: apt install amass",
        "template": "amass enum -passive -d {domain}",
        "purpose": "Cruzar fuentes pasivas adicionales de subdominios.",
    },
    "assetfinder": {
        "phase": "recon",
        "desc": "Búsqueda rápida de subdominios y activos relacionados.",
        "install": "Go: go install github.com/tomnomnom/assetfinder@latest",
        "template": "assetfinder --subs-only {domain}",
        "purpose": "Descubrir activos relacionados con el dominio raíz.",
    },
    "whatweb": {
        "phase": "recon",
        "desc": "Fingerprinting de tecnologías web.",
        "install": "Kali: apt install whatweb",
        "template": "whatweb -a 3 {url}",
        "purpose": "Identificar CMS, frameworks y versiones para buscar CVEs conocidos.",
    },
    "wafw00f": {
        "phase": "recon",
        "desc": "Detección de WAF.",
        "install": "Kali: apt install wafw00f | pip install wafw00f",
        "template": "wafw00f {url}",
        "purpose": "Detectar si hay un WAF que condicione las pruebas posteriores.",
    },
    "httpx": {
        "phase": "discovery",
        "binaries": ["httpx-toolkit", "httpx"],
        "desc": "Sondeo HTTP: estado, título, tecnologías (ProjectDiscovery).",
        "install": "Kali: apt install httpx-toolkit | Go: go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "template": "httpx -u {url} -title -tech-detect -status-code",
        "purpose": "Confirmar qué hosts responden por HTTP y con qué stack.",
    },
    "katana": {
        "phase": "discovery",
        "desc": "Crawler moderno de URLs y endpoints.",
        "install": "Kali: apt install katana | Go: go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "template": "katana -u {url} -depth 2 -silent",
        "purpose": "Descubrir endpoints, parámetros y rutas de la aplicación.",
    },
    "gau": {
        "phase": "discovery",
        "desc": "URLs históricas (Wayback, CommonCrawl, OTX).",
        "install": "Go: go install github.com/lc/gau/v2/cmd/gau@latest",
        "template": "gau --subs {domain}",
        "purpose": "Recuperar URLs históricas con parámetros potencialmente vulnerables.",
    },
    "waybackurls": {
        "phase": "discovery",
        "desc": "URLs del Wayback Machine.",
        "install": "Go: go install github.com/tomnomnom/waybackurls@latest",
        "template": "waybackurls {domain}",
        "purpose": "Encontrar rutas antiguas olvidadas que siguen activas.",
    },
    "katana-js": {
        "phase": "js",
        "binary": "katana",
        "desc": "Crawling con análisis de JavaScript (jsluice): endpoints y secretos ocultos en bundles.",
        "install": "Kali: apt install katana | Go: go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "template": "katana -u {url} -js-crawl -jsluice -depth 2 -silent",
        "purpose": "Extraer de los JS del frontend endpoints ocultos, rutas de API y posibles secretos: la mina de oro del bug bounty moderno.",
    },
    "nuclei-tokens": {
        "phase": "js",
        "binary": "nuclei",
        "desc": "Plantillas nuclei de exposición de tokens, claves y ficheros sensibles.",
        "install": "Kali: apt install nuclei | Go: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "template": "nuclei -u {url} -tags exposure,token -silent -jsonl",
        "purpose": "Detectar API keys, tokens y ficheros de configuración expuestos (.env, .git, backups).",
    },
    "secretfinder": {
        "phase": "js",
        "binary": "secretfinder",
        "desc": "Búsqueda de secretos en archivos JavaScript (m4ll0k).",
        "install": "git clone https://github.com/m4ll0k/SecretFinder && pip install -r SecretFinder/requirements.txt (crea un alias 'secretfinder' a SecretFinder.py)",
        "template": "secretfinder -i {url} -o cli",
        "purpose": "Encontrar api keys, tokens de Google/AWS/Stripe y JWT hardcodeados en el JS.",
    },
    "linkfinder": {
        "phase": "js",
        "binary": "linkfinder",
        "desc": "Extractor de endpoints y rutas desde JavaScript.",
        "install": "git clone https://github.com/GerbenJavado/LinkFinder && pip install -r LinkFinder/requirements.txt (alias 'linkfinder' a linkfinder.py)",
        "template": "linkfinder -i {url} -o cli",
        "purpose": "Descubrir rutas de API no enlazadas desde la UI que amplían la superficie de ataque.",
    },
    "nmap": {
        "phase": "scan",
        "desc": "Escáner de puertos y servicios.",
        "install": "Kali: apt install nmap | Windows: nmap.org/download",
        "template": "nmap -sV -T3 --top-ports 1000 {domain}",
        "purpose": "Detectar puertos abiertos, servicios y versiones vulnerables.",
    },
    "nuclei": {
        "phase": "scan",
        "desc": "Escáner de vulnerabilidades basado en plantillas.",
        "install": "Kali: apt install nuclei | Go: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "template": "nuclei -u {url} -tags exposure,misconfig,cve,redirect,takeover,panel -severity low,medium,high,critical -silent -jsonl",
        "purpose": "Detectar CVEs, misconfigurations y paneles expuestos con PoC verificables (etiquetas acotadas).",
    },
    "nikto": {
        "phase": "scan",
        "desc": "Escáner clásico de servidor web.",
        "install": "Kali: apt install nikto",
        "template": "nikto -h {url} -maxtime 300",
        "purpose": "Buscar configuraciones peligrosas y archivos sensibles en el servidor.",
    },
    "ffuf": {
        "phase": "scan",
        "desc": "Fuzzing de rutas y parámetros.",
        "install": "Kali: apt install ffuf | Go: go install github.com/ffuf/ffuf/v2@latest",
        "template": "ffuf -u {url}/FUZZ -w {seclists}/Discovery/Web-Content/common.txt -mc 200,204,301,302,403",
        "purpose": "Descubrir rutas ocultas, backups y paneles de administración.",
    },
    "gobuster": {
        "phase": "scan",
        "desc": "Fuerza bruta de directorios y DNS.",
        "install": "Kali: apt install gobuster",
        "template": "gobuster dir -u {url} -w /usr/share/wordlists/dirb/common.txt -q",
        "purpose": "Enumerar directorios y archivos accesibles.",
    },
    "dalfox": {
        "phase": "vuln",
        "desc": "Escáner de XSS con verificación.",
        "install": "Go: go install github.com/hahwul/dalfox/v2@latest",
        "template": "dalfox url {url} --silence --only-poc r",
        "purpose": "Buscar XSS reflejado con prueba de concepto.",
    },
    "arjun": {
        "phase": "vuln",
        "desc": "Descubrimiento de parámetros HTTP ocultos.",
        "install": "pip install arjun",
        "template": "arjun -u {url}",
        "purpose": "Encontrar parámetros no documentados que ampliar la superficie de prueba.",
    },
    "sqlmap": {
        "phase": "vuln",
        "desc": "Detección y explotación de SQL injection (usar con cuidado).",
        "install": "Kali: apt install sqlmap",
        "template": "sqlmap -u {url} --batch --level 1 --risk 1 --crawl 2",
        "purpose": "Verificar posibles inyecciones SQL. RUIDOSO: úsalo solo si el programa lo permite.",
    },
    "testssl.sh": {
        "phase": "scan",
        "desc": "Auditoría de configuración TLS/SSL.",
        "install": "Kali: apt install testssl.sh | git clone https://github.com/drwetter/testssl.sh",
        "template": "testssl.sh --quiet {url}",
        "purpose": "Detectar protocolos y cifrados débiles en TLS.",
    },
}

PHASES = ["recon", "discovery", "js", "scan", "vuln"]
PHASE_LABELS = {
    "recon": "Reconocimiento pasivo",
    "discovery": "Descubrimiento de superficie web",
    "js": "Análisis de JavaScript y secretos",
    "scan": "Escaneo de vulnerabilidades",
    "vuln": "Verificación dirigida (activo/ruidoso)",
}


def candidates(name: str, meta: dict = None) -> list:
    """Executable names accepted for a tool, in priority order."""
    meta = meta or TOOLS.get(name, {})
    return list(meta.get("binaries") or [meta.get("binary", name)])


def _valid_binary(tool: str, candidate: str, path: str) -> bool:
    """Reject name collisions such as the Python `httpx` CLI on Kali."""
    if tool == "httpx" and candidate == "httpx":
        try:
            proc = subprocess.run(
                [path, "-version"], capture_output=True, text=True, timeout=4,
            )
            return proc.returncode == 0 and "projectdiscovery" in (proc.stdout + proc.stderr).lower()
        except (OSError, subprocess.SubprocessError):
            return False
    return True


def _which(candidate: str):
    """Locate a binary in PATH, also checking user-level install dirs (GUI launches)."""
    path = shutil.which(candidate)
    if path:
        return path
    for base in (Path.home() / ".local" / "bin", Path.home() / "go" / "bin"):
        probe = base / candidate
        if probe.is_file() and os.access(probe, os.X_OK):
            return str(probe)
    return None


def resolve_binary(name: str, meta: dict = None):
    """Return (executable_name, absolute_path) for the first usable binary, or (None, None)."""
    meta = meta or TOOLS.get(name, {})
    for candidate in candidates(name, meta):
        path = _which(candidate)
        if path and _valid_binary(name, candidate, path):
            return candidate, path
    return None, None


def localize_command(command: str, tool: str) -> str:
    """Use the binary name actually present on this system (e.g. httpx-toolkit on Kali)."""
    binary, _ = resolve_binary(tool)
    if not binary or not command:
        return command
    accepted = set(candidates(tool)) | {tool}
    first, sep, rest = command.partition(" ")
    if first in accepted and first != binary:
        return binary + sep + rest
    return command


def availability() -> list:
    out = []
    for name, meta in TOOLS.items():
        binary, path = resolve_binary(name, meta)
        out.append({
            "name": name,
            "installed": path is not None,
            "path": path or "",
            "binary": binary or candidates(name, meta)[0],
            "phase": meta["phase"],
            "description": meta["desc"],
            "install": meta["install"],
        })
    return out


def installed_names() -> list:
    return [t["name"] for t in availability() if t["installed"]]


MAX_BUILTIN_STEPS = 20


PASSIVE = ("subfinder", "amass", "assetfinder", "gau", "waybackurls")
SUBDOMAIN_TOOLS = ("subfinder", "amass", "assetfinder")
# Never launched by the built-in plan: katana-js and nuclei-tokens cover the same ground
# inside the limits, while these two follow redirects out of scope.
NOT_IN_BUILTIN = ("linkfinder", "secretfinder")


def render(tool: str, host: str, url: str = "", port: int = None, limited: bool = False) -> str:
    """Default command of a tool for one target."""
    literal = f"[{host}]" if ":" in host and "/" not in host else host
    command = resolve_paths(TOOLS[tool]["template"]).format(
        domain=host, url=(url or f"https://{literal}").rstrip("/"))
    if tool == "whatweb" and limited:
        command = command.replace("-a 3", "-a 1")  # higher levels try paths of their own
    if tool == "nmap" and port:
        command = command.replace("--top-ports 1000", f"-p {port}")
    if tool == "nmap" and ":" in host:
        command = command.replace("nmap ", "nmap -6 ", 1)
    return localize_command(command, tool)


def scope_targets(project: dict) -> list:
    """Unique in-scope targets: {host, type, url, port, whole}. Excluded ones are left out."""
    targets, seen = [], set()
    for entry in project.get("in_scope", []):
        etype = (entry.get("type") or "domain").lower()
        raw = (entry.get("value") or "").strip()
        if etype not in scope.NETWORK_TYPES or not raw:
            continue
        base = raw.replace("*.", "", 1) if "://*." in raw or raw.startswith("*.") else raw
        parsed = scope.parse_target(base.rstrip("*"))
        if parsed is None:
            continue
        host = parsed["host"]
        limited = "://" in raw
        literal = f"[{host}]" if ":" in host and "/" not in host else host
        if limited:
            default = scope.DEFAULT_PORTS[parsed["scheme"]]
            port = "" if parsed["port"] == default else f":{parsed['port']}"
            url = f"{parsed['scheme']}://{literal}{port}{parsed['path'] if parsed['path'] != '/' else ''}"
        else:
            port = f":{parsed['port']}" if parsed["port"] else ""
            url = f"https://{literal}{port}{parsed['path'] if parsed['path'] not in (None, '/') else ''}"
        is_range = parsed["net"] is not None and parsed["net"].num_addresses > 1
        allowed = scope.check_target(host if is_range else url, project.get("in_scope"), project.get("out_scope"))
        if not allowed["allowed"] or url in seen:
            continue
        seen.add(url)
        targets.append({"host": host, "type": "cidr" if is_range else "ip" if parsed["net"] is not None else etype,
                        "url": url, "port": parsed["port"], "limited": allowed["path_limited"]})
    return targets


def _suits(name: str, target: dict) -> bool:
    if target["type"] == "cidr":
        return name == "nmap"
    if target["type"] == "ip" and name in PASSIVE:
        return False
    if name == "testssl.sh" and target["url"].startswith("http://"):
        return False
    return not (target["limited"] and name in ("nmap", "nuclei", "nuclei-tokens", "nikto", "ffuf", "gobuster", "sqlmap", "dalfox"))


def builtin_plan(project: dict, phases: list) -> list:
    """Deterministic, bounded methodology plan when no LLM is configured.

    One step per tool per phase, rotating across in-scope targets so a scan
    stays useful and finishes in a reasonable time even with broad wildcards.
    Follow-up steps on newly discovered assets are added by the agent.
    """
    targets = scope_targets(project)
    if not targets:
        return []
    steps, cursor = [], 0
    for phase in phases:
        for name, meta in TOOLS.items():
            if meta["phase"] != phase or name in NOT_IN_BUILTIN:
                continue
            usable = [t for t in targets if _suits(name, t)]
            if name in SUBDOMAIN_TOOLS:
                usable = [t for t in usable if t["type"] == "wildcard"] or usable
            if not usable:
                continue
            chosen = usable[cursor % len(usable)]
            cursor += 1
            steps.append({
                "phase": phase,
                "title": f"{name} → {chosen['host']}",
                "tool": name,
                "command": render(name, chosen["host"], chosen["url"], chosen["port"], chosen["limited"]),
                "target": chosen["host"],
                "purpose": meta["purpose"],
            })
            if len(steps) >= MAX_BUILTIN_STEPS:
                return steps
    return steps


def manual_guide(step: dict, identity: dict = None, rate: int = 10) -> str:
    meta = TOOLS.get(step.get("tool"), {})
    command = localize_command(resolve_paths(step.get("command", "")), step.get("tool", ""))
    identity = identity or {}
    must = [f"- `{h}`" for h in identity.get("headers") or []]
    if identity.get("user_agent"):
        must.append(f"- `User-Agent: {identity['user_agent']}`")
    if step.get("tool") in PASSIVE:
        must = []
    lines = [
        f"### {step.get('title') or step.get('tool')}",
        "",
        f"**Objetivo de este paso:** {step.get('purpose', '')}",
        "",
        "**1. Instala la herramienta si no la tienes:**",
        "```bash",
        meta.get("install", "Consulta la documentación oficial de la herramienta."),
        "```",
        "",
        "**2. Ejecuta el comando exacto:**",
        "```bash",
        command,
        "```",
        "",
        f"**Antes de pulsar Enter:** no pases de {rate} peticiones por segundo y no sigas redirecciones "
        "a dominios que no estén en el scope.",
        *(["El programa exige estas cabeceras en cada petición. Si el comando no las lleva, añádelas:", *must]
          if must else []),
        "",
        "**3. Qué buscar en la salida:** " + meta.get("desc", ""),
        "Copia cualquier resultado anómalo (CVEs, paneles expuestos, errores, subdominios raros).",
        "📸 **Captura de evidencia:** guarda una captura de la terminal con el comando y la salida",
        "relevante visible (y de la URL en el navegador si aplica). La usarás al crear el hallazgo.",
        "",
        "**4. Pega la salida completa** (o sube un .txt) y pulsa «Enviar resultado».",
        "Cuando no te quede nada pendiente, pulsa «Analizar con IA».",
    ]
    return "\n".join(lines)
