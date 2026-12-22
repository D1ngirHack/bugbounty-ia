"""Revisión estática de repositorios de código in-scope con reglas OWASP Top 10 (2021).

Pensado para activos de tipo «Otro activo» (p. ej. github.com/owner/repo) que el
scope autoriza a revisar como código fuente pero no a escanear por red.

- Clona el repositorio in-scope en una carpeta local (solo lectura) y lo analiza
  con reglas heurísticas por línea para A01–A10, secretos y ficheros peligrosos.
- Devuelve candidatos de hallazgo con archivo, línea, evidencia, severidad,
  categoría OWASP, descripción, remediación y pasos de reproducción (`grep`).
- Solo procesa repositorios declarados como «Otro activo» en el scope.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from . import db

REPOS_ROOT = db.DATA_DIR / "repos"
MAX_FILES = 4000
MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next",
             "coverage", "vendor", "staticfiles", ".idea", ".vscode"}
SKIP_FILE_RE = re.compile(r"(?i)(?:^|/)(?:seed[_-][^/]*\.py|seeds?/[^/]*|[^/]*\.min\.js|[^/]*\.map)$")
SKIP_PARTS = {"migrations", "fixtures"}
TEXT_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go", ".rb", ".php",
             ".yml", ".yaml", ".json", ".env", ".ini", ".cfg", ".conf", ".toml", ".sh", ".sql",
             ".html", ".htm", ".xml", ".txt", ".properties"}
FILES_OF_INTEREST = {"requirements.txt", "constraints.txt", "package.json", "composer.json",
                     "Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env",
                     ".env.example", "settings.py", "config.py", "pom.xml", "go.mod"}

# (rule_id, owasp_code, owasp_name, severity, title, regex, description, remediation, exts|None)
RULES: list[dict] = [
    # ---------------- A01:2021 Broken Access Control ----------------
    {"id": "a01-empty-permissions", "owasp": "A01:2021", "owasp_name": "Broken Access Control",
     "severity": "high", "title": "Permisos vacíos / AllowAny en vista (sin control de acceso)",
     "vuln_type": "Broken Access Control (OWASP A01:2021)",
     "regex": r"permission_classes\s*=\s*\[\s*(?:AllowAny\s*)?\]|permission_classes\s*=\s*\[[^\]]*AllowAny",
     "description": "La vista declara permisos vacíos o AllowAny: cualquier usuario (o anónimo) puede invocarla. Si expone datos o acciones, es un fallo de control de acceso.",
     "remediation": "Define permission_classes con IsAuthenticated y comprueba en el servidor la propiedad del objeto y el rol del usuario.",
     "exts": (".py",)},
    {"id": "a01-fields-all", "owasp": "A01:2021", "owasp_name": "Broken Access Control",
     "severity": "medium", "title": "Serializer con fields = '__all__' (exposición excesiva / mass assignment)",
     "vuln_type": "Excessive Data Exposure / Mass Assignment (OWASP A01:2021)",
     "regex": r"\bfields\s*=\s*['\"]__all__['\"]",
     "description": "El serializer expone o acepta todos los campos del modelo, incluidos posibles campos internos o privilegiados (role, is_admin, secretos…).",
     "remediation": "Enumera explícitamente los campos permitidos y marca los sensibles como read_only.",
     "exts": (".py",)},
    {"id": "a01-idor-get-object", "owasp": "A01:2021", "owasp_name": "Broken Access Control",
     "severity": "medium", "title": "Posible IDOR/BOLA: objeto obtenido por ID sin filtrar por propietario",
     "vuln_type": "IDOR/BOLA (OWASP A01:2021)",
     "regex": r"(?:get_object_or_404|\.objects\.get(?:_or_create)?|find_by_id|findById)\s*\([^)]*(?:pk|id|user_id)\b",
     "description": "Se busca un objeto únicamente por su ID. Si no se filtra también por el usuario/tenant autenticado, otra cuenta puede leerlo (IDOR/BOLA).",
     "remediation": "Filtra por propietario/tenant en la consulta (p. ej. .get(pk=pk, owner=request.user)) o usa permisos por objeto.",
     "exts": (".py", ".js", ".ts")},
    # ---------------- A02:2021 Cryptographic Failures ----------------
    {"id": "a02-hardcoded-secret", "owasp": "A02:2021", "owasp_name": "Cryptographic Failures",
     "severity": "high", "title": "Secreto/clave hardcodeada en el código",
     "vuln_type": "Hardcoded Secret / Cryptographic Failures (OWASP A02:2021)",
     "regex": r"(?i)(?:SECRET_KEY|API_KEY|APIKEY|ACCESS_TOKEN|PRIVATE_KEY|CLIENT_SECRET|PASSWORD)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
     "description": "Hay una clave o secreto escrito directamente en el código. Si el repositorio es público, cualquiera puede leerlo y usarlo.",
     "remediation": "Mueve los secretos a variables de entorno/gestor de secretos y rota la clave filtrada.",
     "exts": None},
    {"id": "a02-weak-hash", "owasp": "A02:2021", "owasp_name": "Cryptographic Failures",
     "severity": "medium", "title": "Uso de hash criptográficamente débil (MD5/SHA1)",
     "vuln_type": "Weak Cryptography (OWASP A02:2021)",
     "regex": r"hashlib\.(?:md5|sha1)\s*\(|createHash\(\s*['\"](?:md5|sha1)['\"]",
     "description": "MD5/SHA1 no son seguros para contraseñas ni firmas; pueden romperse por fuerza bruta o colisiones.",
     "remediation": "Usa bcrypt/argon2 para contraseñas y SHA-256+ para integridad.",
     "exts": (".py", ".js", ".ts", ".php", ".java", ".go")},
    {"id": "a02-ssl-verify-false", "owasp": "A02:2021", "owasp_name": "Cryptographic Failures",
     "severity": "medium", "title": "Verificación TLS desactivada (verify=False)",
     "vuln_type": "TLS Verification Disabled (OWASP A02:2021)",
     "regex": r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)",
     "description": "Se desactiva la verificación del certificado TLS: un atacante en la red podría interceptar la conexión (MITM).",
     "remediation": "Activa la verificación TLS (verify=True) y usa certificados válidos.",
     "exts": (".py", ".js", ".ts", ".php", ".rb", ".go")},
    # ---------------- A03:2021 Injection ----------------
    {"id": "a03-raw-sql", "owasp": "A03:2021", "owasp_name": "Injection",
     "severity": "high", "title": "Posible SQL Injection: consulta construida con concatenación/f-string",
     "vuln_type": "SQL Injection (OWASP A03:2021)",
     "regex": r"(?:\.execute|\.raw|\.query)\s*\(\s*(?:f['\"]|['\"].*?%|['\"].*?\.format\s*\(|['\"].*?\|\||.*?\+\s*[a-zA-Z_])",
     "description": "La consulta SQL se construye dinámicamente con datos de entrada. Si no se parametriza, permite inyección SQL.",
     "remediation": "Usa consultas parametrizadas / ORM con placeholders (?) y nunca concatenes entrada del usuario.",
     "exts": (".py", ".js", ".ts", ".php", ".java", ".go", ".rb")},
    {"id": "a03-eval", "owasp": "A03:2021", "owasp_name": "Injection",
     "severity": "high", "title": "Uso de eval()/exec() (ejecución de código)",
     "vuln_type": "Code Injection / RCE (OWASP A03:2021)",
     "regex": r"\b(?:eval|exec)\s*\(|new\s+Function\s*\(",
     "description": "eval/exec ejecuta código arbitrario si recibe datos de entrada; permite RCE o XSS según el contexto.",
     "remediation": "Elimina eval/exec y usa análisis/parseo seguro (JSON, ast.literal_eval, etc.).",
     "exts": (".py", ".js", ".ts", ".jsx", ".tsx", ".php")},
    {"id": "a03-shell-true", "owasp": "A03:2021", "owasp_name": "Injection",
     "severity": "high", "title": "Command Injection: subprocess/os con shell=True",
     "vuln_type": "Command Injection / RCE (OWASP A03:2021)",
     "regex": r"shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\(|child_process\.(?:exec|execSync)\s*\(",
     "description": "Se ejecutan comandos a través del shell; si el comando incluye datos de entrada, permite inyección de comandos.",
     "remediation": "Usa listas de argumentos (shell=False) con subprocess y valida/escapa la entrada.",
     "exts": (".py", ".js", ".ts")},
    {"id": "a03-ssti", "owasp": "A03:2021", "owasp_name": "Injection",
     "severity": "high", "title": "Renderizado de plantilla con datos dinámicos (SSTI)",
     "vuln_type": "SSTI (OWASP A03:2021)",
     "regex": r"render_template_string\s*\(|Template\s*\([^)]*\)\.render\s*\(|without escape|mark_safe\s*\(",
     "description": "Se renderiza una plantilla con contenido dinámico o se marca HTML como seguro sin escapar; puede llevar a SSTI o XSS.",
     "remediation": "Usa plantillas estáticas y escapa la salida; evita mark_safe/render_template_string con entrada del usuario.",
     "exts": (".py", ".js", ".ts", ".jsx", ".tsx", ".php")},
    {"id": "a03-unsafe-yaml", "owasp": "A03:2021", "owasp_name": "Injection",
     "severity": "high", "title": "Deserialización insegura (yaml.load / pickle.loads)",
     "vuln_type": "Insecure Deserialization (OWASP A03:2021)",
     "regex": r"yaml\.load\s*\((?![^)]*(?:Loader|safe_load))|pickle\.loads?\s*\(|marshal\.loads?\s*\(",
     "description": "Deserializar datos no confiables con yaml.load (sin Loader seguro) o pickle puede ejecutar código arbitrario.",
     "remediation": "Usa yaml.safe_load y evita pickle/marshal con datos externos; usa JSON.",
     "exts": (".py",)},
    {"id": "a03-dom-xss", "owasp": "A03:2021", "owasp_name": "Injection",
     "severity": "medium", "title": "Posible XSS DOM: asignación a innerHTML/dangerouslySetInnerHTML",
     "vuln_type": "XSS / Cross-Site Scripting (OWASP A03:2021)",
     "regex": r"\.innerHTML\s*=(?!=)|dangerouslySetInnerHTML",
     "description": "Se inserta contenido HTML sin sanear; si proviene de la entrada del usuario, es XSS almacenado/reflejado en el navegador.",
     "remediation": "Usa textContent o sanea con DOMPurify antes de insertar HTML.",
     "exts": (".js", ".jsx", ".ts", ".tsx")},
    # ---------------- A04:2021 Insecure Design ----------------
    {"id": "a04-debug-default-true", "owasp": "A04:2021", "owasp_name": "Insecure Design",
     "severity": "high", "title": "DEBUG por defecto verdadero (despliegue inseguro)",
     "vuln_type": "Insecure Default Configuration (OWASP A04:2021)",
     "regex": r"DEBUG\s*=\s*os\.getenv\(\s*['\"]DEBUG['\"]\s*,\s*['\"](?:True|1|true)['\"]\s*\)|DEBUG\s*=\s*True",
     "description": "Si no se define la variable de entorno DEBUG, el modo depuración queda activo: expone trazas, configuración y puede activar lógica de prueba.",
     "remediation": "Usa como valor por defecto False (DEBUG = os.getenv('DEBUG', 'False') == 'True') y revisa endpoints solo activos en DEBUG.",
     "exts": (".py",)},
    {"id": "a04-simulate-flow", "owasp": "A04:2021", "owasp_name": "Insecure Design",
     "severity": "medium", "title": "Lógica de negocio de simulación/prueba accesible desde la app",
     "vuln_type": "Business Logic / Insecure Design (OWASP A04:2021)",
     "regex": r"(?i)(?:simulate|mock|test)[_ -]?(?:subscribe|payment|checkout|purchase)|bypass[_ -]?payment",
     "description": "Existe lógica de simulación de pagos/suscripciones. Si no está bien protegida o se activa con DEBUG, permite obtener servicios gratis.",
     "remediation": "Elimina o protege por completo esas rutas fuera de entornos de desarrollo y valida el pago en servidor.",
     "exts": (".py", ".js", ".ts")},
    # ---------------- A05:2021 Security Misconfiguration ----------------
    {"id": "a05-allowed-hosts-wildcard", "owasp": "A05:2021", "owasp_name": "Security Misconfiguration",
     "severity": "medium", "title": "ALLOWED_HOSTS con comodín (*)",
     "vuln_type": "Security Misconfiguration (OWASP A05:2021)",
     "regex": r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]",
     "description": "Aceptar cualquier Host puede facilitar host header injection y envenenamiento de enlaces (reset, caché).",
     "remediation": "Restringe ALLOWED_HOSTS a los dominios reales del programa.",
     "exts": (".py",)},
    {"id": "a05-cors-all", "owasp": "A05:2021", "owasp_name": "Security Misconfiguration",
     "severity": "medium", "title": "CORS abierto a cualquier origen con credenciales",
     "vuln_type": "CORS Misconfiguration (OWASP A05:2021)",
     "regex": r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|Access-Control-Allow-Origin\s*[:=]\s*['\"]\*['\"]|origin\s*:\s*true",
     "description": "CORS permite cualquier origen; si además permite credenciales, una web maliciosa puede leer respuestas autenticadas.",
     "remediation": "Lista blanca de orígenes y no uses comodín con credenciales.",
     "exts": (".py", ".js", ".ts")},
    {"id": "a05-cookie-flags", "owasp": "A05:2021", "owasp_name": "Security Misconfiguration",
     "severity": "medium", "title": "Cookies de sesión inseguras (SECURE/HTTPONLY desactivados)",
     "vuln_type": "Insecure Cookie Flags (OWASP A05:2021)",
     "regex": r"(?:CSRF|SESSION)_COOKIE_(?:SECURE|HTTPONLY|SAMESITE)\s*=\s*False",
     "description": "Cookies sin Secure/HttpOnly/SameSite aumentan el riesgo de robo por XSS o envío en HTTP.",
     "remediation": "Activa SESSION_COOKIE_SECURE, HTTPONLY y SAMESITE=Lax/Strict en producción.",
     "exts": (".py",)},
    {"id": "a05-secret-exposed-key", "owasp": "A05:2021", "owasp_name": "Security Misconfiguration",
     "severity": "high", "title": "Clave/API key real expuesta en el código",
     "vuln_type": "Exposed Secret (OWASP A05:2021)",
     "regex": r"AIza[0-9A-Za-z_\-]{35}|sk_live_[0-9A-Za-z]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
     "description": "Se detecta una credencial con formato real (Google/Firebase, Stripe live, AWS o clave privada). Valídala con una llamada mínima y no abuses.",
     "remediation": "Rota la clave, restringe su uso y no la incluyas en el repositorio; usa variables de entorno/gestor de secretos.",
     "exts": None},
    # ---------------- A06:2021 Vulnerable and Outdated Components ----------------
    {"id": "a06-eol-component", "owasp": "A06:2021", "owasp_name": "Vulnerable and Outdated Components",
     "severity": "medium", "title": "Dependencia en versión antigua/EOL (revisar CVEs)",
     "vuln_type": "Vulnerable and Outdated Components (OWASP A06:2021)",
     "regex": None,  # se evalúa aparte con _check_dependencies
     "description": "Hay dependencias con versiones antiguas que pueden acumular CVEs conocidas.",
     "remediation": "Actualiza a la última versión estable y monitoriza con auditorías (pip-audit, npm audit, Dependabot).",
     "exts": None},
    # ---------------- A07:2021 Identification and Authentication Failures ----------------
    {"id": "a07-no-password-validators", "owasp": "A07:2021", "owasp_name": "Identification and Authentication Failures",
     "severity": "medium", "title": "Validadores de contraseña desactivados",
     "vuln_type": "Weak Authentication (OWASP A07:2021)",
     "regex": r"AUTH_PASSWORD_VALIDATORS\s*=\s*\[\s*\]|password_validators\s*=\s*None",
     "description": "Sin validadores de contraseña se permiten contraseñas débiles (p. ej. '1234').",
     "remediation": "Activa AUTH_PASSWORD_VALIDATORS con longitud mínima y comprobación contra contraseñas comunes.",
     "exts": (".py",)},
    {"id": "a07-jwt-weak", "owasp": "A07:2021", "owasp_name": "Identification and Authentication Failures",
     "severity": "high", "title": "JWT con verificación desactivada o algoritmo none",
     "vuln_type": "JWT Weakness (OWASP A07:2021)",
     "regex": r"jwt\.decode\([^)]*(?:verify\s*=\s*False|options\s*=\s*\{[^}]*verify_signature[^}]*False)|algorithms\s*=\s*\[\s*['\"]none['\"]",
     "description": "Aceptar tokens sin verificar firma o con alg=none permite falsificar tokens y suplantar usuarios.",
     "remediation": "Verifica siempre la firma y limita algorithms a los permitidos (p. ej. ['HS256']).",
     "exts": (".py", ".js", ".ts")},
    # ---------------- A08:2021 Software and Data Integrity Failures ----------------
    {"id": "a08-deserialization", "owasp": "A08:2021", "owasp_name": "Software and Data Integrity Failures",
     "severity": "high", "title": "Deserialización de datos no confiables (pickle/yaml/marshal)",
     "vuln_type": "Insecure Deserialization (OWASP A08:2021)",
     "regex": r"pickle\.loads?\s*\(|marshal\.loads?\s*\(|yaml\.load\s*\((?![^)]*(?:Loader|safe_load))|jsonpickle\.decode\s*\(",
     "description": "Deserializar datos controlados por el atacante puede ejecutar código arbitrario.",
     "remediation": "Usa JSON o yaml.safe_load y valida el esquema antes de procesar.",
     "exts": (".py",)},
    {"id": "a08-eval-integrity", "owasp": "A08:2021", "owasp_name": "Software and Data Integrity Failures",
     "severity": "high", "title": "Ejecución dinámica de código en datos (eval/exec/Function)",
     "vuln_type": "Code Injection (OWASP A08:2021)",
     "regex": r"\beval\s*\(|exec\s*\(|new\s+Function\s*\(",
     "description": "Evaluar datos como código rompe la integridad del software y suele llevar a RCE/XSS.",
     "remediation": "Sustituye eval/exec por parseo seguro y listas de valores permitidos.",
     "exts": (".py", ".js", ".ts", ".php")},
    # ---------------- A09:2021 Logging and Monitoring Failures ----------------
    {"id": "a09-no-logging", "owasp": "A09:2021", "owasp_name": "Security Logging and Monitoring Failures",
     "severity": "info", "title": "No se detecta configuración de LOGGING (revisión manual A09)",
     "vuln_type": "Security Logging and Monitoring Failures (OWASP A09:2021)",
     "regex": None,  # se evalúa aparte con _check_logging
     "description": "No hay LOGGING configurado en settings; sin trazas de eventos de seguridad es difícil detectar ataques.",
     "remediation": "Configura LOGGING (nivel INFO/WARNING combinado con logs de autenticación y alertas).",
     "exts": None},
    # ---------------- A10:2021 SSRF ----------------
    {"id": "a10-ssrf-url", "owasp": "A10:2021", "owasp_name": "Server-Side Request Forgery (SSRF)",
     "severity": "medium", "title": "Posible SSRF: petición saliente con URL dinámica",
     "vuln_type": "Server-Side Request Forgery (OWASP A10:2021)",
     "regex": r"(?:requests|httpx|axios|fetch)\.(?:get|post|put|request)\(\s*[a-zA-Z_][a-zA-Z0-9_]*|\burlopen\s*\(\s*[a-zA-Z_]",
     "description": "Se hace una petición HTTP a una URL que parece variable. Si viene de la entrada del usuario, puede permitir SSRF (acceso a metadata/localhost).",
     "remediation": "Valida la URL con una lista blanca de dominios/esquemas y bloquea IPs privadas/metadata.",
     "exts": (".py", ".js", ".ts", ".php", ".go")},
]

# Versiones mínimas orientativas (mayor, menor) por librería para A06.
MIN_SAFE_VERSIONS = {
    "django": (3, 2), "flask": (2, 0), "requests": (2, 20), "pyyaml": (5, 4), "jinja2": (3, 1),
    "pillow": (9, 0), "cryptography": (41, 0), "urllib3": (2, 0), "sqlalchemy": (2, 0),
    "lodash": (4, 17), "express": (4, 17), "axios": (1, 6), "jquery": (3, 5),
    "react": (16, 14), "next": (13, 0), "jsonwebtoken": (9, 0), "moment": (2, 29),
    "django-rest-framework": (3, 12), "djangorestframework": (3, 12),
}


def repo_entries(project: dict) -> list[dict]:
    """Entradas de scope de tipo «Otro activo» que son repositorios de código."""
    out = []
    for e in (project or {}).get("in_scope") or []:
        if (e.get("type") or "").lower() != "other":
            continue
        val = (e.get("value") or "").strip()
        if re.search(r"(?i)(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[^\s/]+/[^\s/]+", val) \
                or val.startswith("git@"):
            out.append(e)
    return out


def normalize_repo_url(value: str) -> tuple[str, str] | None:
    """Devuelve (url_clone, nombre_repo) para una entrada de repositorio, o None."""
    val = (value or "").strip()
    if val.startswith("git@"):
        m = re.match(r"git@([^:]+):(.+?)(?:\.git)?$", val)
        if not m:
            return None
        host, path = m.group(1), m.group(2)
        parts = [p for p in path.split("/") if p]
        if len(parts) < 2:
            return None
        return f"https://{host}/{parts[0]}/{parts[1]}.git", parts[1]
    m = re.search(r"(?i)((?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/([^\s/#?]+)/([^\s/#?]+))", val)
    if not m:
        return None
    host, owner, repo = m.group(1).split("/", 1)[0], m.group(2), m.group(3)
    repo = repo[:-4] if repo.endswith(".git") else repo
    return f"https://{host}/{owner}/{repo}.git", repo


def repo_workspace(project: dict) -> dict | None:
    """Prepara y devuelve {base, repo_dir, repo_name, url} (clona si falta), o None."""
    entries = repo_entries(project)
    if not entries:
        return None
    info = None
    for e in entries:
        n = normalize_repo_url(e.get("value", ""))
        if n:
            info = n
            break
    if not info:
        return None
    url, name = info
    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{project.get('id', 'p')}_{name}")[:80]
    base = REPOS_ROOT / slug
    repo_dir = base / name
    try:
        base.mkdir(parents=True, exist_ok=True)
        if not (repo_dir / ".git").exists():
            subprocess.run(["git", "clone", "--depth", "1", "--quiet", url, str(repo_dir)],
                           capture_output=True, timeout=120, check=False)
    except Exception:  # noqa: BLE001
        pass
    if not repo_dir.exists():
        return None
    return {"base": base, "repo_dir": repo_dir, "repo_name": name, "url": url, "scope_value": entries[0].get("value", "")}


def _iter_files(root: Path):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if count >= MAX_FILES:
                return
            p = Path(dirpath) / fn
            low_rel = str(p).replace("\\", "/").lower()
            if SKIP_FILE_RE.search(low_rel) or any(f"/{part}/" in low_rel for part in SKIP_PARTS):
                continue
            ext = p.suffix.lower()
            low = fn.lower()
            if ext not in TEXT_EXTS and fn not in FILES_OF_INTEREST and low not in (".env", "dockerfile", "makefile"):
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            count += 1
            yield p


def _check_dependencies(path: Path, rel: str) -> list[dict]:
    """A06: busca dependencias declaradas con versión antigua conocida."""
    out = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    low = path.name.lower()
    deps = []
    if low in ("requirements.txt", "constraints.txt"):
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*(?:==|>=|~=|<=)\s*([0-9]+)(?:\.([0-9]+))?", line)
            if m:
                deps.append((m.group(1).lower(), int(m.group(2)), int(m.group(3) or 0), line.strip()))
    elif low == "package.json":
        try:
            data = json.loads(text)
            for key in ("dependencies", "devDependencies"):
                for name, ver in (data.get(key) or {}).items():
                    m = re.match(r"[\^~>=<\s]*([0-9]+)(?:\.([0-9]+))?", str(ver))
                    if m:
                        deps.append((name.lower(), int(m.group(1)), int(m.group(2) or 0), f'"{name}": "{ver}"'))
        except ValueError:
            pass
    for name, major, minor, raw in deps:
        safe = MIN_SAFE_VERSIONS.get(name)
        if safe and (major, minor) < safe:
            out.append({
                "rule_id": "a06-eol-component", "owasp": "A06:2021",
                "owasp_name": "Vulnerable and Outdated Components",
                "severity": "medium",
                "title": f"Componente desactualizado: {name} {major}.{minor}",
                "vuln_type": "Vulnerable and Outdated Components (OWASP A06:2021)",
                "file": rel, "line": 0,
                "evidence": raw[:300],
                "description": f"«{name}» está en una versión antigua ({major}.{minor}) que puede tener CVEs conocidas.",
                "remediation": f"Actualiza «{name}» a una versión soportada (>= {safe[0]}.{safe[1]}) y ejecuta pip-audit/npm audit.",
                "grep": raw.split(":")[0][:60],
            })
    return out


def _check_logging(root: Path, files: list[tuple[Path, str]]) -> list[dict]:
    """A09: aviso informativo si hay settings.py sin LOGGING configurado."""
    settings_files = [(p, r) for p, r in files if p.name == "settings.py"]
    if not settings_files:
        return []
    found = False
    for p, _ in settings_files:
        try:
            if re.search(r"^\s*LOGGING\s*=", p.read_text(encoding="utf-8", errors="replace"), re.M):
                found = True
                break
        except OSError:
            continue
    if found:
        return []
    p, rel = settings_files[0]
    return [{
        "rule_id": "a09-no-logging", "owasp": "A09:2021",
        "owasp_name": "Security Logging and Monitoring Failures",
        "severity": "info", "title": "No se detecta configuración de LOGGING (revisión manual A09)",
        "vuln_type": "Security Logging and Monitoring Failures (OWASP A09:2021)",
        "file": rel, "line": 0, "evidence": "No hay bloque LOGGING en settings.py",
        "description": "Sin configuración de logging es difícil detectar y monitorizar eventos de seguridad.",
        "remediation": "Configura LOGGING y revisa logs de autenticación/errores; añade alertas.",
        "grep": "LOGGING",
    }]


def analyze_repo(workspace: dict, project: dict, max_findings: int = 60) -> dict:
    """Escanea el repo clonado y devuelve candidatos de hallazgo (sin guardar en BD)."""
    repo_dir: Path = workspace["repo_dir"]
    repo_dir_res = repo_dir.resolve()
    files = list(_iter_files(repo_dir_res))
    findings, seen = [], set()
    for p in files:
        try:
            rel = str(p.relative_to(repo_dir_res))
        except ValueError:
            continue
        ext = p.suffix.lower()
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for rule in RULES:
            rx = rule.get("regex")
            if not rx:
                continue
            exts = rule.get("exts")
            if exts and ext not in exts:
                continue
            pattern = re.compile(rx)
            for idx, line in enumerate(lines, 1):
                if len(line) > 4000:
                    continue
                if pattern.search(line):
                    key = (rule["id"], rel, idx)
                    if key in seen:
                        continue
                    seen.add(key)
                    token = line.strip()[:70]
                    findings.append({
                        "rule_id": rule["id"], "owasp": rule["owasp"],
                        "owasp_name": rule["owasp_name"], "severity": rule["severity"],
                        "title": rule["title"], "vuln_type": rule["vuln_type"],
                        "file": rel, "line": idx, "evidence": line.strip()[:400],
                        "description": rule["description"], "remediation": rule["remediation"],
                        "grep": token,
                    })
                    if len(findings) >= max_findings:
                        break
            if len(findings) >= max_findings:
                break
        findings += _check_dependencies(p, rel)
    findings += _check_logging(repo_dir_res, [(p, str(p.relative_to(repo_dir_res))) for p in files])
    # Deduplicar por (regla, archivo, línea) y limitar
    out, seen2 = [], set()
    for f in findings:
        k = (f.get("rule_id"), f.get("file"), f.get("line"))
        if k in seen2:
            continue
        seen2.add(k)
        out.append(f)
    return {"files_scanned": len(files), "findings": out[:max_findings]}


def to_finding_payload(candidate: dict, project: dict, workspace: dict) -> dict:
    """Convierte un candidato en el dict de hallazgo que espera la app."""
    base = (workspace.get("scope_value") or "").strip()
    asset = f"{base.rstrip('/')}/{candidate['file']}" if base else candidate["file"]
    title = candidate["title"]
    if candidate.get("line"):
        title = f"{title} ({candidate['file']}:{candidate['line']})"
    grep = candidate.get("grep") or ""
    cmd_file = candidate["file"]
    repro = [{
        "title": f"Localizar en {candidate['file']}",
        "detail": "Abre el archivo en el clon del repositorio y revisa la línea indicada; comprueba si el patrón es Real y explotable según el contexto.",
        "command": f"grep -n -F '{candidate['evidence'][:60].replace(chr(39), '')}' {cmd_file}" if candidate.get("line") else f"grep -n -i '{grep[:60]}' {cmd_file}",
        "expected": f"Ver la línea {candidate.get('line') or '?'} con el patrón vulnerable y confirmar que se alcanza con datos del usuario.",
        "screenshot": f"Captura del editor/terminal mostrando {candidate['file']}:{candidate.get('line') or '?'} con la línea marcada.",
    }]
    return {
        "title": title,
        "severity": candidate["severity"],
        "asset": asset,
        "vuln_type": candidate["vuln_type"],
        "description": candidate["description"],
        "impact": "",
        "remediation": candidate["remediation"],
        "evidence": candidate.get("evidence", ""),
        "reproduction": repro,
        "status": "draft",
        "source": "manual",
        "owasp": candidate.get("owasp", ""),
    }


def analyze_project(project: dict) -> dict:
    """Clona (si falta) el repo in-scope, analiza y guarda hallazgos nuevos (dedupe)."""
    if not repo_entries(project):
        return {"error": "El proyecto no tiene un repositorio de código como «Otro activo» en el scope."}
    ws = repo_workspace(project)
    if not ws:
        return {"error": "No se pudo clonar/abrir el repositorio in-scope (revisa la URL y la conexión)."}
    res = analyze_repo(ws, project)
    from . import agent, methodology  # evitar ciclos
    saved = db.query("SELECT title, asset, vuln_type FROM findings WHERE project_id = ?", (project["id"],))
    created = 0
    for cand in res["findings"]:
        payload = to_finding_payload(cand, project, ws)
        norm = lambda s: re.sub(r"\s+", " ", str(s or "").strip().lower()).rstrip("/")
        if any(norm(payload["asset"]) == norm(s["asset"]) and norm(payload["title"]) == norm(s["title"]) for s in saved):
            continue
        try:
            payload["reproduction"] = agent._enrich_reproduction(payload, payload["reproduction"])
            dup = methodology.dup_heuristic(payload, project)
            advice = methodology.submission_advice({**payload, **dup}, project)
            db.insert("findings", {**payload, **dup, **advice, "project_id": project["id"], "screenshots": []})
            saved.append({"title": payload["title"], "asset": payload["asset"], "vuln_type": payload["vuln_type"]})
            created += 1
        except Exception:  # noqa: BLE001
            continue
    return {
        "ok": True, "repo": ws["url"], "files_scanned": res["files_scanned"],
        "candidates": len(res["findings"]), "created": created,
        "owasp": sorted({f["owasp"] for f in res["findings"]}),
        "findings": [{k: f.get(k) for k in ("rule_id", "owasp", "owasp_name", "severity", "title", "file", "line", "evidence")}
                     for f in res["findings"]],
    }
