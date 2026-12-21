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
        "template": "whatweb -a 3 https://{domain}",
        "purpose": "Identificar CMS, frameworks y versiones para buscar CVEs conocidos.",
    },
    "wafw00f": {
        "phase": "recon",
        "desc": "Detección de WAF.",
        "install": "Kali: apt install wafw00f | pip install wafw00f",
        "template": "wafw00f https://{domain}",
        "purpose": "Detectar si hay un WAF que condicione las pruebas posteriores.",
    },
    "httpx": {
        "phase": "discovery",
        "binaries": ["httpx-toolkit", "httpx"],
        "desc": "Sondeo HTTP: estado, título, tecnologías (ProjectDiscovery).",
        "install": "Kali: apt install httpx-toolkit | Go: go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "template": "httpx -u https://{domain} -title -tech-detect -status-code -follow-redirects",
        "purpose": "Confirmar qué hosts responden por HTTP y con qué stack.",
    },
    "katana": {
        "phase": "discovery",
        "desc": "Crawler moderno de URLs y endpoints.",
        "install": "Kali: apt install katana | Go: go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "template": "katana -u https://{domain} -depth 2 -silent",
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
        "template": "katana -u https://{domain} -js-crawl -jsluice -depth 2 -silent",
        "purpose": "Extraer de los JS del frontend endpoints ocultos, rutas de API y posibles secretos: la mina de oro del bug bounty moderno.",
    },
    "nuclei-tokens": {
        "phase": "js",
        "binary": "nuclei",
        "desc": "Plantillas nuclei de exposición de tokens, claves y ficheros sensibles.",
        "install": "Kali: apt install nuclei | Go: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "template": "nuclei -u https://{domain} -tags exposure,token -rate-limit 30 -silent -jsonl",
        "purpose": "Detectar API keys, tokens y ficheros de configuración expuestos (.env, .git, backups).",
    },
    "secretfinder": {
        "phase": "js",
        "binary": "secretfinder",
        "desc": "Búsqueda de secretos en archivos JavaScript (m4ll0k).",
        "install": "git clone https://github.com/m4ll0k/SecretFinder && pip install -r SecretFinder/requirements.txt (crea un alias 'secretfinder' a SecretFinder.py)",
        "template": "secretfinder -i https://{domain} -o cli",
        "purpose": "Encontrar api keys, tokens de Google/AWS/Stripe y JWT hardcodeados en el JS.",
    },
    "linkfinder": {
        "phase": "js",
        "binary": "linkfinder",
        "desc": "Extractor de endpoints y rutas desde JavaScript.",
        "install": "git clone https://github.com/GerbenJavado/LinkFinder && pip install -r LinkFinder/requirements.txt (alias 'linkfinder' a linkfinder.py)",
        "template": "linkfinder -i https://{domain} -o cli",
        "purpose": "Descubrir rutas de API no enlazadas desde la UI que amplían la superficie de ataque.",
    },
    "nmap": {
        "phase": "scan",
        "desc": "Escáner de puertos y servicios.",
        "install": "Kali: apt install nmap | Windows: nmap.org/download",
        "template": "nmap -sV -sC -T4 --top-ports 1000 {domain}",
        "purpose": "Detectar puertos abiertos, servicios y versiones vulnerables.",
    },
    "nuclei": {
        "phase": "scan",
        "desc": "Escáner de vulnerabilidades basado en plantillas.",
        "install": "Kali: apt install nuclei | Go: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "template": "nuclei -u https://{domain} -severity low,medium,high,critical -rate-limit 30 -silent -jsonl",
        "purpose": "Detectar CVEs, misconfigurations y paneles expuestos con PoC verificables.",
    },
    "nikto": {
        "phase": "scan",
        "desc": "Escáner clásico de servidor web.",
        "install": "Kali: apt install nikto",
        "template": "nikto -h https://{domain} -Tuning 1234567890 -maxtime 300",
        "purpose": "Buscar configuraciones peligrosas y archivos sensibles en el servidor.",
    },
    "ffuf": {
        "phase": "scan",
        "desc": "Fuzzing de rutas y parámetros.",
        "install": "Kali: apt install ffuf | Go: go install github.com/ffuf/ffuf/v2@latest",
        "template": "ffuf -u https://{domain}/FUZZ -w {seclists}/Discovery/Web-Content/common.txt -mc 200,204,301,302,403 -t 20 -rate 40",
        "purpose": "Descubrir rutas ocultas, backups y paneles de administración.",
    },
    "gobuster": {
        "phase": "scan",
        "desc": "Fuerza bruta de directorios y DNS.",
        "install": "Kali: apt install gobuster",
        "template": "gobuster dir -u https://{domain} -w /usr/share/wordlists/dirb/common.txt -t 20 -q",
        "purpose": "Enumerar directorios y archivos accesibles.",
    },
    "dalfox": {
        "phase": "vuln",
        "desc": "Escáner de XSS con verificación.",
        "install": "Go: go install github.com/hahwul/dalfox/v2@latest",
        "template": "dalfox url https://{domain} --silence --only-poc r",
        "purpose": "Buscar XSS reflejado con prueba de concepto.",
    },
    "arjun": {
        "phase": "vuln",
        "desc": "Descubrimiento de parámetros HTTP ocultos.",
        "install": "pip install arjun",
        "template": "arjun -u https://{domain}",
        "purpose": "Encontrar parámetros no documentados que ampliar la superficie de prueba.",
    },
    "sqlmap": {
        "phase": "vuln",
        "desc": "Detección y explotación de SQL injection (usar con cuidado).",
        "install": "Kali: apt install sqlmap",
        "template": "sqlmap -u https://{domain}/ --batch --level 1 --risk 1 --crawl 2",
        "purpose": "Verificar posibles inyecciones SQL. RUIDOSO: úsalo solo si el programa lo permite.",
    },
    "testssl.sh": {
        "phase": "scan",
        "desc": "Auditoría de configuración TLS/SSL.",
        "install": "Kali: apt install testssl.sh | git clone https://github.com/drwetter/testssl.sh",
        "template": "testssl.sh --quiet https://{domain}",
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


def scope_targets(project: dict) -> list:
    """Unique (host-or-cidr, entry_type) pairs from the project's in-scope entries."""
    targets, seen = [], set()
    for entry in project.get("in_scope", []):
        etype = (entry.get("type") or "domain").lower()
        if etype not in ("domain", "wildcard", "url", "ip", "cidr"):
            continue
        raw = (entry.get("value") or "").strip()
        if not raw:
            continue
        value = raw if etype == "cidr" else (scope.host_of(raw) or raw)
        key = value.lower()
        if key and key not in seen:
            seen.add(key)
            targets.append((value, etype))
    return targets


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
            if meta["phase"] != phase:
                continue
            chosen = None
            for _ in range(len(targets)):
                value, etype = targets[cursor % len(targets)]
                cursor += 1
                if etype == "cidr" and name != "nmap":
                    continue  # CIDR ranges only make sense for nmap
                chosen = value
                break
            if chosen is None:
                continue
            steps.append({
                "phase": phase,
                "title": f"{name} → {chosen}",
                "tool": name,
                "command": localize_command(resolve_paths(meta["template"]).format(domain=chosen), name),
                "target": chosen,
                "purpose": meta["purpose"],
            })
            if len(steps) >= MAX_BUILTIN_STEPS:
                return steps
    return steps


def manual_guide(step: dict) -> str:
    meta = TOOLS.get(step.get("tool"), {})
    command = localize_command(resolve_paths(step.get("command", "")), step.get("tool", ""))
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
        "**3. Qué buscar en la salida:** " + meta.get("desc", ""),
        "Copia cualquier resultado anómalo (CVEs, paneles expuestos, errores, subdominios raros).",
        "📸 **Captura de evidencia:** guarda una captura de la terminal con el comando y la salida",
        "relevante visible (y de la URL en el navegador si aplica). La usarás al crear el hallazgo.",
        "",
        "**4. Pega la salida completa en el campo «Resultado manual» de este paso** y pulsa",
        "«Analizar con IA» en el escaneo para que la IA evalúe los resultados.",
    ]
    return "\n".join(lines)
