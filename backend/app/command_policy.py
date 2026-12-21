"""Closed list of options the app may run by itself, per tool.

`build()` turns a proposed command (AI, built-in plan or follow-up) into the exact
argument list to execute, or explains why it will not run:

- ok:          run `argv` as is (with `files` created in its working directory).
- blocked:     a target is out of scope. Never offered as a manual task.
- manual:      the app cannot run it safely; the person may decide to.
- needs_input: something must be filled in first (see `needs`).

Options that read target lists, write files, use proxies, load scripts, extract data
or open shells are deliberately not declared, so they are never run automatically.
"""
import math
import re
import shlex
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import scope, tools

HEADER_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]*):\s?([^\r\n]*)$")
SAFE_TEXT_RE = re.compile(r"^[\w .,:;=+*/|()\[\]\\^$?%&@#!~'\"-]{0,300}$")
FORBIDDEN_HEADERS = {"host", "x-forwarded-host", "x-original-url", "x-rewrite-url", "content-length",
                     "transfer-encoding"}
WORDLIST_DIRS = (Path("/usr/share/wordlists"), Path("/usr/share/seclists"),
                 Path.home() / ".local" / "share" / "seclists")
DEFAULT_RATE = 10

ALWAYS_MANUAL = {
    "testssl.sh": "testssl.sh no permite limitar la velocidad de sus conexiones.",
    "linkfinder": "linkfinder sigue redirecciones y no se le puede impedir, así que podría salir del scope.",
    "secretfinder": "secretfinder sigue redirecciones y no se le puede impedir, así que podría salir del scope.",
}


class Blocked(Exception):
    pass


class Manual(Exception):
    pass


# --------------------------------------------------------------------- option kinds
def target(value, ctx):
    """One or more comma-separated network targets, all of them in scope."""
    for part in value.split(","):
        ctx.add_target(part)
    return value


def domain(value, ctx):
    """Domain queried in passive third-party sources; the target itself gets no traffic."""
    for part in value.split(","):
        t = scope.parse_target(part)
        if t is None or t["net"] is not None or not scope.host_in_scope(part, ctx.project):
            raise Blocked(f"«{part[:120]}» no está en los activos in-scope del programa.")
        if t["path"] is not None or t["port"]:
            raise Manual(f"Se esperaba un dominio, no «{part[:120]}».")
    return value


def integer(low, high):
    def kind(value, ctx):
        if not re.fullmatch(r"\d{1,9}", value) or not low <= int(value) <= high:
            raise Manual(f"solo la ejecuto con un valor entre {low} y {high}")
        return value
    return kind


def choice(*allowed):
    def kind(value, ctx):
        if not all(v in allowed for v in value.split(",")):
            raise Manual("solo la ejecuto con: " + ", ".join(allowed))
        return value
    return kind


def text(value, ctx):
    if not SAFE_TEXT_RE.match(value) or value.startswith(("-", "/", "~", "@")) or ".." in value:
        raise Manual("el valor no es de un tipo que reconozca")
    return value


def codes(value, ctx):
    if not re.fullmatch(r"[\d,\-<>=]{1,120}|all", value):
        raise Manual("esperaba una lista de números")
    return value


def header(value, ctx):
    m = HEADER_RE.match(value)
    if not m or m.group(1).lower() in FORBIDDEN_HEADERS or "FUZZ" in value:
        raise Manual("esa cabecera puede cambiar el destino de la petición o no es válida")
    ctx.headers.append((m.group(1), m.group(2)))
    return None


def user_agent(value, ctx):
    if "\n" in value or "\r" in value:
        raise Manual("el valor no es válido")
    ctx.headers.append(("User-Agent", value))
    return None


def rate(value, ctx):
    if not re.fullmatch(r"\d{1,6}", value):
        raise Manual("esperaba un número")
    if int(value) > 0:
        ctx.rate = min(ctx.rate, int(value))
    return None


def wordlist(value, ctx):
    path = value[:-5] if value.endswith(":FUZZ") else value
    # Lexical check: links inside these folders are the system's or the person's own.
    if ".." in Path(path).parts or not any(Path(path).is_relative_to(d) for d in WORDLIST_DIRS):
        raise Manual("solo uso diccionarios de SecLists o /usr/share/wordlists")
    return value


def ports(value, ctx):
    ranges = []
    for part in value.split(","):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m or not 1 <= int(m.group(1)) <= int(m.group(2) or m.group(1)) <= 65535:
            raise Manual("esperaba puertos como 80,443 o 1-1000")
        ranges.append((int(m.group(1)), int(m.group(2) or m.group(1))))
    ctx.ports += ranges
    return value


def template(value, ctx):
    for part in value.split(","):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", part) or ".." in part:
            raise Manual("solo uso plantillas del repositorio oficial, por su ruta relativa")
    return value


def tuning(value, ctx):
    """Nikto test groups. 6 is denial of service; `x` inverts the list and could re-add it."""
    kept = value.replace("6", "")
    if not re.fullmatch(r"[0-9a-e]+", kept):
        raise Manual("solo uso grupos de pruebas de nikto sin denegación de servicio")
    ctx.state["tuning"] = kept
    return None


def nmap_script(value, ctx):
    # NSE scripts for HTTP follow redirects to sibling domains, so none is allowed.
    if not all(v in ("ssl-cert", "ssl-enum-ciphers", "ssh-hostkey", "banner") for v in value.split(",")):
        raise Manual("los scripts web de nmap siguen redirecciones y podrían salir del scope")
    return value


# Exit codes that mean success. dalfox uses 1 for «XSS found».
OK_EXIT_CODES = {"dalfox": (0, 1)}

SWITCH, DROP, DROP_VALUE = "switch", "drop", "drop_value"


# --------------------------------------------------------------------- tool specs
class Spec:
    """Declared options of one tool.

    options: {"-a --alias": kind}. The first name is the one used in the final command.
    """

    def __init__(self, options, enforce, positional=None, max_positional=1, prefix=(), passive=False,
                 walker=False, attached=(), ranges=False, bare_host=True):
        self.kinds, self.canonical = {}, {}
        for names, kind in options.items():
            names = names.split()
            for n in names:
                self.kinds[n] = kind
                self.canonical[n] = names[0]
        self.enforce, self.positional, self.max_positional = enforce, positional, max_positional
        self.prefix, self.passive, self.walker = tuple(prefix), passive, walker
        self.attached, self.ranges, self.bare_host = attached, ranges, bare_host

    def lookup(self, name):
        if name in self.kinds:
            return name
        # Go tools accept -opt and --opt alike.
        alt = name[1:] if name.startswith("--") else "-" + name
        return alt if len(name) > 2 and alt in self.kinds else None


class Context:
    def __init__(self, project, identity, spec):
        self.project, self.spec = project, spec
        self.identity = identity
        self.headers, self.targets, self.ports, self.verdicts = [], [], [], []
        self.state, self.files = {}, {}
        self.dropped, self.note = [], ""
        try:
            self.rate = max(1, int(project.get("rate_limit") or DEFAULT_RATE))
        except (TypeError, ValueError):
            self.rate = DEFAULT_RATE

    def add_target(self, value):
        self.targets.append(value)

    def check_targets(self):
        if not self.targets:
            raise Manual("No he podido identificar el objetivo del comando.")
        fuzz = [v for v in self.targets if "FUZZ" in re.sub(r"^https?://", "", v).split("/")[0]]
        if fuzz:
            raise Manual("El comando prueba nombres de host al azar y podría tocar activos excluidos.")
        for value in self.targets:
            v = scope.check_target(value, self.project.get("in_scope"), self.project.get("out_scope"),
                                   ports=self.ports)
            if not v["allowed"]:
                raise Blocked(v["reason"])
            self.verdicts.append(v)
        parsed = [scope.parse_target(v) for v in self.targets]
        if not self.spec.ranges and any(t["net"] is not None and t["net"].num_addresses > 1 for t in parsed):
            raise Manual("Esta herramienta no puede recorrer un rango respetando las exclusiones. Usa nmap.")
        if self.spec.walker or self.state.get("walker"):
            for v in self.verdicts:
                if v["path_limited"]:
                    raise Manual(f"La herramienta prueba rutas por su cuenta y en «{v['host']}» solo está "
                                 f"autorizado {', '.join(v['path_prefixes'])}.")
                if v["excluded_paths"]:
                    raise Manual(f"La herramienta prueba rutas por su cuenta y en «{v['host']}» está "
                                 f"excluido {', '.join(v['excluded_paths'])}.")

    @property
    def port_limited(self):
        return any(v["port_limited"] for v in self.verdicts)

    def all_headers(self):
        """Program headers always win over the ones in the command."""
        ident = [tuple(p.strip() for p in h.split(":", 1)) for h in self.identity.get("headers") or [] if ":" in h]
        if self.identity.get("user_agent"):
            ident.append(("User-Agent", self.identity["user_agent"]))
        taken = {k.lower() for k, _ in ident}
        return [(k, v) for k, v in self.headers if k.lower() not in taken] + ident

    def header_args(self, flag):
        return [x for k, v in self.all_headers() for x in (flag, f"{k}: {v}")]

    def split_ua(self):
        ua = [v for k, v in self.all_headers() if k.lower() == "user-agent"]
        return (ua[-1] if ua else ""), [(k, v) for k, v in self.all_headers() if k.lower() != "user-agent"]

    @property
    def delay_seconds(self):
        return max(1, math.ceil(1 / self.rate))


def _passive(*extra):
    return lambda ctx: list(extra)


def _httpx(ctx):
    return ["-rl", str(ctx.rate), "-location", "-duc", *ctx.header_args("-H")]


def site_regex(value: str, prefix: str = "/") -> str:
    """Regex for the URLs of exactly one site (scheme, host and port), below a path."""
    t = scope.parse_target(value)
    if t["scheme"] is None:
        raise Manual("Para limitar el rastreo hace falta la URL completa, con http:// o https://.")
    default = scope.DEFAULT_PORTS[t["scheme"]]
    port = f"(:{default})?" if t["port"] == default else f":{t['port']}"
    host = f"[{t['host']}]" if ":" in t["host"] else t["host"]
    body = re.escape(prefix.rstrip("/")).replace(r"\*", "[^/]*")
    return f"^{t['scheme']}://{re.escape(host)}{port}{body}([/?#]|$)"


def _katana(ctx):
    allowed = [site_regex(value, prefix) for value, v in zip(ctx.targets, ctx.verdicts)
               for prefix in v["path_prefixes"] or ["/"]]
    out = [x for rx in allowed for x in ("-cs", rx)]
    for v in ctx.verdicts:
        for path in v["excluded_paths"]:
            out += ["-cos", "(?i)" + re.escape(path).replace(r"\*", "[^/]*")]
        if v["path_limited"] and ctx.state.get("known_files"):
            raise Manual("robots.txt y sitemap.xml quedan fuera de la ruta autorizada.")
    return ["-fs", "fqdn", "-dr", *out, "-rl", str(ctx.rate), "-c", "2", "-p", "1", "-duc", *ctx.header_args("-H")]


def _known_files(value, ctx):
    ctx.state["known_files"] = True
    return choice("all", "robotstxt", "sitemapxml")(value, ctx)


NUCLEI_TAGS = "dos,fuzz,fuzzing,intrusive,bruteforce,brute-force,default-login,token-spray,oast,oob"

def nuclei_dirs():
    return (Path.home() / "nuclei-templates", Path.home() / ".local" / "nuclei-templates")


@lru_cache(maxsize=1)
def _unsuitable_templates(base: str, stamp: float) -> tuple:
    """Templates that contact a fixed port or a third party instead of the given target,
    or whose requests go out without the headers the app adds (digest and raw ones)."""
    out, root = [], Path(base)
    for path in root.glob("http/**/*.yaml"):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        body = data[data.find(b"\nhttp:"):] if b"\nhttp:" in data else data
        if re.search(rb"^\s*self-contained:\s*true", data, re.M) or re.search(
                rb"\{\{(?:Host|Hostname|RootURL|BaseURL|FQDN)\}\}:[0-9{]", body) or re.search(
                rb"^\s*-\s*[\"']?https?://[A-Za-z0-9]", body, re.M) or re.search(
                rb"^\s*(?:@Host:|digest-username:|unsafe:\s*true)", body, re.M):
            out.append(str(path.relative_to(root)))
    return tuple(sorted(out))


def _nuclei(ctx):
    base = next((d for d in nuclei_dirs() if (d / "http").is_dir()), None)
    if base is None:
        raise Manual("Faltan las plantillas oficiales de nuclei. Descárgalas con: nuclei -update-templates")
    ctx.files["excluidas.txt"] = "\n".join(_unsuitable_templates(str(base), (base / "http").stat().st_mtime)) + "\n"
    tags = ",".join([NUCLEI_TAGS, *ctx.state.get("etags", [])])
    return ["-rl", str(ctx.rate), "-c", "5", "-dr", "-ni", "-duc", "-etags", tags, "-et", "excluidas.txt",
            "-pt", "http", *ctx.header_args("-H")]


def _etags(value, ctx):
    ctx.state.setdefault("etags", []).append(text(value, ctx))
    return None


def _whatweb(ctx):
    ua, rest = ctx.split_ua()
    out = ["--follow-redirect=never", "--max-threads=1", f"--wait={ctx.delay_seconds}", "--color=never"]
    out += [f"--user-agent={ua}"] if ua else []
    return out + [f"--header={k}:{v}" for k, v in rest]


def _aggression(value, ctx):
    if value not in ("1", "3"):
        raise Manual("solo la ejecuto con nivel 1 o 3")
    ctx.state["walker"] = value == "3"
    return value


def _wafw00f(ctx):
    headers = ctx.all_headers()
    if any(k.lower() == "user-agent" for k, _ in headers):
        raise Manual("wafw00f quita el User-Agent en algunas de sus peticiones y el programa lo exige en todas.")
    if any(":" in v for _, v in headers):
        raise Manual("wafw00f no admite cabeceras con «:» en su valor.")
    if not headers:
        return ["--noredirect", "--no-colors"]
    ctx.files["cabeceras.txt"] = "".join(f"{k}: {v}\n" for k, v in headers)
    return ["--noredirect", "--no-colors", "-H", "cabeceras.txt"]


def _ffuf(ctx):
    if ctx.state.get("wordlist") is None:
        raise Manual("Falta el diccionario (-w).")
    return ["-rate", str(ctx.rate), "-noninteractive", *ctx.header_args("-H")]


def _need_wordlist(value, ctx):
    ctx.state["wordlist"] = value
    return wordlist(value, ctx)


def _gobuster(ctx):
    if ctx.state.get("wordlist") is None:
        raise Manual("Falta el diccionario (-w).")
    ua, rest = ctx.split_ua()
    out = ["-t", "1", "--delay", f"{math.ceil(1000 / ctx.rate)}ms", "--no-progress", "--no-color"]
    out += ["-a", ua] if ua else []
    return out + [x for k, v in rest for x in ("-H", f"{k}: {v}")]


def _nikto(ctx):
    ua, rest = ctx.split_ua()
    # put_del_test uploads and deletes a file; shellshock replaces the User-Agent.
    plugins = "@@DEFAULT;-put_del_test" + (";-shellshock" if ua else "")
    out = ["-Plugins", plugins, "-Tuning", ctx.state.get("tuning") or "123457890abcde", "-Pause", str(ctx.delay_seconds),
           "-ask", "no", "-nointeractive", "-nocheck"]
    out += ["-useragent", ua] if ua else []
    return out + [x for k, v in rest for x in ("-Add-header", f"{k}: {v}")]


def _nmap(ctx):
    if ctx.all_headers() and ctx.state.get("http_probes"):
        ctx.dropped.append("-sV")
        ctx.note = ("Sin detección de versiones (-sV): esas sondas no pueden llevar las cabeceras que exige "
                    "el programa.")
    excluded = [n for v in ctx.verdicts for n in v["excluded_nets"]]
    # The limit is for HTTP requests; a port scan is counted in (much smaller) packets.
    return (["--exclude", ",".join(excluded)] if excluded else []) + ["--max-rate", str(ctx.rate * 10)]


def _dalfox(ctx):
    ua, rest = ctx.split_ua()
    out = ["--rate-limit", str(ctx.rate), "--workers", "5"]
    if ua or rest:
        # Its discovery replaces the mandatory headers with test values: name the parameters instead.
        params = list(dict.fromkeys(k for t in ctx.targets for k, _ in parse_qsl(urlsplit(t).query, True)))
        if not params:
            raise Manual("Sin parámetros en la URL, dalfox los busca cambiando las cabeceras que exige el programa.")
        out += ["--skip-discovery", *[x for name in params for x in ("-p", name)]]
    out += ["--user-agent", ua] if ua else []
    return out + [x for k, v in rest for x in ("-H", f"{k}: {v}")]


def _arjun(ctx):
    out = ["--rate-limit", str(ctx.rate), "-t", "1", "--disable-redirects"]
    headers = ctx.all_headers()
    return out + (["--headers", "\n".join(f"{k}: {v}" for k, v in headers)] if headers else [])


def _sqlmap(ctx):
    ua, rest = ctx.split_ua()
    out = ["--batch", "--threads=1", f"--delay={round(1 / ctx.rate, 2)}", "--ignore-redirects",
           # --batch would accept disguising itself as a browser and raising the risk level.
           "--skip-waf", "--answers=extending=N,follow=N", "--output-dir=salida"]
    if ctx.state.get("walker"):
        out.append("--scope=" + site_regex(ctx.targets[0]))
    out += [f"--user-agent={ua}"] if ua else []
    return out + (["--headers=" + "\\n".join(f"{k}: {v}" for k, v in rest)] if rest else [])


def _crawl(value, ctx):
    ctx.state["walker"] = True
    return integer(1, 2)(value, ctx)


OUTPUT = {"-silent": SWITCH, "-nc -no-color": SWITCH, "-v -verbose": SWITCH, "-timeout": integer(1, 60)}

_NUCLEI = Spec({
    **OUTPUT, "-u -target": target, "-s -severity": choice("info", "low", "medium", "high", "critical", "unknown"),
    "-es -exclude-severity": choice("info", "low", "medium", "high", "critical", "unknown"),
    "-tags": text, "-etags -exclude-tags": _etags, "-t -templates": template, "-id -template-id": text,
    "-j -jsonl": SWITCH, "-as -automatic-scan": SWITCH, "-nh -no-httpx": SWITCH, "-stats": SWITCH,
    "-retries": integer(0, 3), "-rl -rate-limit": rate, "-c -concurrency": DROP_VALUE, "-bs -bulk-size": DROP_VALUE,
    "-H -header": header, "-fr -follow-redirects": DROP, "-fhr -follow-host-redirects": DROP,
    "-dr -disable-redirects": DROP, "-ni -no-interactsh": DROP, "-duc -disable-update-check": DROP,
}, _nuclei, walker=True)

_KATANA = Spec({
    **OUTPUT, "-u -list": target, "-d -depth": integer(1, 5), "-jc -js-crawl": SWITCH, "-jsl -jsluice": SWITCH,
    "-ct -crawl-duration": text, "-kf -known-files": _known_files, "-j -jsonl": SWITCH, "-td -tech-detect": SWITCH,
    "-iqp -ignore-query-params": SWITCH, "-f -field": text, "-ef -extension-filter": text,
    "-em -extension-match": text, "-retry": integer(0, 3), "-mdp -max-domain-pages": integer(1, 5000),
    "-c -concurrency": DROP_VALUE, "-p -parallelism": DROP_VALUE, "-rd -delay": integer(0, 60),
    "-rl -rate-limit": rate, "-H -headers": header, "-fs -field-scope": DROP_VALUE,
    "-cs -crawl-scope": DROP_VALUE, "-dr -disable-redirects": DROP, "-duc -disable-update-check": DROP,
}, _katana)

SPECS = {
    "subfinder": Spec({
        **OUTPUT, "-d -domain": domain, "-all": SWITCH, "-recursive": SWITCH, "-t": integer(1, 50),
        "-max-time": integer(1, 30), "-oJ -json": SWITCH, "-cs -collect-sources": SWITCH, "-s -sources": text,
        "-es -exclude-sources": text, "-rl -rate-limit": integer(1, 100), "-duc -disable-update-check": DROP,
    }, _passive("-duc"), passive=True),
    "amass": Spec({
        "-d": domain, "-passive": DROP, "-timeout": integer(1, 60), "-silent": SWITCH, "-nocolor": SWITCH,
        "-v": SWITCH,
    }, _passive("-passive"), prefix=("enum",), passive=True),
    "assetfinder": Spec({"--subs-only": DROP}, _passive("--subs-only"), positional=domain, passive=True),
    "gau": Spec({
        "--subs": SWITCH, "--providers": choice("wayback", "commoncrawl", "otx", "urlscan"), "--fp": SWITCH,
        "--threads": integer(1, 10), "--timeout": integer(1, 120), "--retries": integer(0, 10), "--json": SWITCH,
        "--verbose": SWITCH, "--blacklist": text, "--fc": codes, "--mc": codes, "--ft": text, "--mt": text,
        "--from": integer(199001, 210012), "--to": integer(199001, 210012),
    }, _passive(), positional=domain, passive=True),
    "waybackurls": Spec({"-no-subs": SWITCH, "-dates": SWITCH}, _passive(), positional=domain, passive=True),
    "whatweb": Spec({
        "-a --aggression": _aggression, "-q --quiet": SWITCH, "-v --verbose": SWITCH, "--no-errors": SWITCH,
        "--color --colour": DROP_VALUE, "-t --max-threads": DROP_VALUE, "--open-timeout": integer(1, 60),
        "--read-timeout": integer(1, 60), "--wait": DROP_VALUE, "--follow-redirect": DROP_VALUE,
        "-U --user-agent": user_agent, "-H --header": header,
    }, _whatweb, positional=target, attached=("-a",)),
    "wafw00f": Spec({
        "-a --findall": SWITCH, "-v --verbose": SWITCH, "-r --noredirect": DROP, "--no-colors": DROP,
        "-T --timeout": integer(1, 60),
    }, _wafw00f, positional=target),
    "httpx": Spec({
        **OUTPUT, "-u -target": target, "-sc -status-code": SWITCH, "-cl -content-length": SWITCH,
        "-ct -content-type": SWITCH, "-location": DROP, "-title": SWITCH, "-server -web-server": SWITCH,
        "-td -tech-detect": SWITCH, "-method": SWITCH, "-ip": SWITCH, "-cname": SWITCH, "-cdn": SWITCH,
        "-rt -response-time": SWITCH, "-lc -line-count": SWITCH, "-wc -word-count": SWITCH, "-probe": SWITCH,
        "-j -json": SWITCH, "-mc -match-code": codes, "-fc -filter-code": codes, "-retries": integer(0, 3),
        "-t -threads": integer(1, 50), "-rl -rate-limit": rate, "-H -header": header,
        "-fr -follow-redirects": DROP, "-fhr -follow-host-redirects": DROP, "-random-agent": DROP,
        "-duc -disable-update-check": DROP, "-hash": choice("md5", "mmh3", "simhash", "sha1", "sha256", "sha512"),
    }, _httpx),
    "katana": _KATANA,
    "katana-js": _KATANA,
    "nuclei": _NUCLEI,
    "nuclei-tokens": _NUCLEI,
    "nmap": Spec({
        "-sV -A": "http_probe", "-sC": DROP, "-sS": SWITCH, "-sT": SWITCH, "-Pn": SWITCH,
        "-n": SWITCH, "-F": SWITCH, "--open": SWITCH, "--reason": SWITCH, "-v": SWITCH, "-6": SWITCH,
        "-T": integer(0, 4), "-p": ports, "--top-ports": integer(1, 65535), "--script": nmap_script,
        "--max-retries": integer(0, 10), "--host-timeout": text, "--max-rate": DROP_VALUE,
        "--min-rate": DROP_VALUE, "--version-light": SWITCH,
    }, _nmap, positional=target, max_positional=16, attached=("-p", "-T"), ranges=True),
    "nikto": Spec({
        "-h -host -url": target, "-Tuning": tuning, "-maxtime": text, "-ssl": SWITCH, "-nossl": SWITCH,
        "-timeout": integer(1, 60), "-Pause": DROP_VALUE, "-ask": DROP_VALUE, "-nointeractive": DROP,
        "-nocheck": DROP, "-no404": SWITCH, "-useragent": user_agent, "-Add-header": header,
    }, _nikto, walker=True),
    "ffuf": Spec({
        "-u": target, "-w": _need_wordlist, "-mc": codes, "-ml": codes, "-ms": codes, "-mw": codes, "-mt": codes,
        "-mr": text, "-fc": codes, "-fl": codes, "-fs": codes, "-fw": codes, "-ft": codes, "-fr": text,
        "-t": integer(1, 40), "-p": text, "-rate": rate, "-timeout": integer(1, 60), "-maxtime": integer(1, 3600),
        "-maxtime-job": integer(1, 3600), "-ac": SWITCH, "-s": SWITCH, "-v": SWITCH, "-c": DROP, "-json": SWITCH,
        "-e": text, "-ic": SWITCH, "-sf": SWITCH, "-se": SWITCH, "-sa": SWITCH, "-X": choice("GET", "HEAD"),
        "-H": header, "-b": text, "-r": DROP, "-noninteractive": DROP, "-recursion": SWITCH,
        "-recursion-depth": integer(1, 2),
    }, _ffuf, walker=True),
    "gobuster": Spec({
        "-u --url": target, "-w --wordlist": _need_wordlist, "-t --threads": DROP_VALUE, "-q --quiet": SWITCH,
        "-x --extensions": text, "-s --status-codes": codes, "-b --status-codes-blacklist": codes,
        "-e --expanded": SWITCH, "-n --no-status": SWITCH, "--timeout": text, "--delay -d": DROP_VALUE,
        "--no-error": SWITCH, "--no-progress": DROP, "--no-color": DROP, "-r --follow-redirect": DROP,
        "--exclude-length": codes, "-f --add-slash": SWITCH, "-a --useragent": user_agent, "-H --headers": header,
    }, _gobuster, prefix=("dir",), walker=True),
    "dalfox": Spec({
        "-S --silence": SWITCH, "--only-poc": choice("v", "r", "a", "i", "V", "R", "A", "I"), "--no-color": SWITCH,
        "-f --format": choice("plain", "json", "jsonl", "markdown"), "-p --param": text, "--workers": DROP_VALUE,
        "--delay": integer(0, 60000), "--timeout": integer(1, 60), "-r --rate-limit --rl": rate,
        "-F --follow-redirects": DROP, "--skip-mining": SWITCH, "--skip-mining-dict": SWITCH,
        "--skip-mining-dom": SWITCH, "--only-discovery": SWITCH, "--user-agent": user_agent,
        "-H --headers --header": header,
    }, _dalfox, prefix=("url",), positional=target, walker=True),
    "arjun": Spec({
        "-u": target, "-m": choice("GET"), "-t": DROP_VALUE, "-d": integer(0, 60), "-T": integer(1, 60),
        "-w": wordlist, "-c": integer(1, 500), "-q": SWITCH, "--stable": SWITCH, "--rate-limit": rate,
        "--disable-redirects": DROP,
    }, _arjun),
    "sqlmap": Spec({
        "-u --url": target, "--batch": DROP, "--level": integer(1, 3), "--risk": integer(1, 1), "--crawl": _crawl,
        "-p": text, "--dbms": text, "--technique": choice("B", "E", "U", "T", "BE", "BET", "BEU", "BEUT", "EU"),
        "--threads": DROP_VALUE, "--timeout": integer(1, 60), "--retries": integer(0, 5), "--smart": SWITCH,
        "--flush-session": SWITCH, "--random-agent": DROP, "--delay": DROP_VALUE, "-v": integer(0, 3),
        "--ignore-redirects": DROP, "-A --user-agent": user_agent, "-H --header": header, "--cookie": text,
    }, _sqlmap),
    "testssl.sh": Spec({"--quiet": SWITCH, "--fast": SWITCH, "--color": integer(0, 3)}, _passive(), positional=target),
    "linkfinder": Spec({"-i --input": target, "-o --output": choice("cli")}, _passive()),
    "secretfinder": Spec({"-i --input": target, "-o --output": choice("cli")}, _passive()),
}


# --------------------------------------------------------------------- build
def _parse(argv, spec, ctx):
    """Validate every token. Returns (option args, positionals)."""
    rest = list(argv[1:])
    for word in spec.prefix:
        if not rest or rest.pop(0) != word:
            raise Manual(f"Solo ejecuto «{argv[0]} {' '.join(spec.prefix)}».")
    out, positionals = [], []
    while rest:
        tok = rest.pop(0)
        if not tok.startswith("-") or tok == "-":
            if spec.positional is None or len(positionals) >= spec.max_positional:
                raise Manual(f"No reconozco «{tok[:80]}» en este comando.")
            spec.positional(tok, ctx)
            positionals.append(tok)
            continue
        name, eq, value = tok.partition("=")
        key = spec.lookup(name)
        if key is None:
            short = next((a for a in spec.attached if tok.startswith(a) and len(tok) > len(a)), None)
            if short is None:
                # An undeclared option may still carry an out-of-scope target: that is a block.
                for hidden in (value, rest[0] if rest and not rest[0].startswith("-") else ""):
                    t = scope.parse_target(hidden) if "://" in hidden else None
                    if t and not scope.is_in_scope(hidden, ctx.project):
                        raise Blocked(f"«{t['host']}» no está en los activos in-scope del programa.")
                raise Manual(f"La app no ejecuta sola la opción {name}. Comprueba si el programa la permite.")
            key, eq, value = short, "=", tok[len(short):]
        kind, canon = spec.kinds[key], spec.canonical[key]
        if kind in (SWITCH, DROP, "http_probe"):
            if eq and value.lower() not in ("true", "1"):
                raise Manual(f"No reconozco el valor de {name}.")
            if kind == "http_probe":
                ctx.state["http_probes"] = True
            if kind != DROP and canon not in out:
                out.append(canon)
            continue
        if not eq:
            if not rest:
                raise Manual(f"A la opción {name} le falta su valor.")
            value = rest.pop(0)
        if kind == DROP_VALUE:
            continue
        try:
            value = kind(value, ctx)
        except Manual as e:
            raise Manual(f"Opción {name}: {e}. Comprueba si el programa la permite.") from None
        if value is None:
            continue
        if canon in spec.attached:
            out.append(canon + value)
        elif canon.startswith("--") and spec in (SPECS["sqlmap"], SPECS["whatweb"]):
            out.append(f"{canon}={value}")
        else:
            out += [canon, value]
    return out, positionals


def build(tool: str, argv: list, project: dict, identity: dict) -> dict:
    """Validate a command and return exactly what may be executed (see module docstring)."""
    res = {"status": "manual", "reason": "", "argv": [], "files": {}, "needs": [], "note": ""}
    spec = SPECS.get(tool)
    if spec is None or not argv:
        return {**res, "status": "blocked", "reason": "Herramienta no permitida por el registro."}
    if argv[0] not in set(tools.candidates(tool)) | {tool}:
        return {**res, "status": "blocked", "reason": "El comando no empieza por la herramienta declarada."}
    ctx = Context(project, identity or {}, spec)
    problem = None
    try:
        try:
            options, positionals = _parse(argv, spec, ctx)
        except Manual as e:
            problem = e  # an out-of-scope target must win over «manual»
        if not spec.passive and (ctx.targets or not problem):
            try:
                ctx.check_targets()
            except Manual as e:
                problem = problem or e
        if problem:
            raise problem
        if tool in ALWAYS_MANUAL:
            raise Manual(ALWAYS_MANUAL[tool])
        if spec.passive and not ctx.state and not positionals and "-d" not in options:
            raise Manual("No he podido identificar el objetivo del comando.")
        if not spec.passive and ctx.identity.get("missing"):
            return {**res, "status": "needs_input", "needs": ctx.identity["missing"],
                    "reason": "El programa exige identificarte en cada petición y falta algún dato."}
        enforced = spec.enforce(ctx)
    except Blocked as e:
        return {**res, "status": "blocked", "reason": str(e)}
    except Manual as e:
        return {**res, "reason": str(e)}
    options = [o for o in options if o not in ctx.dropped]
    return {**res, "status": "ok", "note": ctx.note, "argv": [argv[0], *spec.prefix, *options, *enforced, *positionals],
            "files": ctx.files}


def options_text(names) -> str:
    """Options the AI may use, for its prompt."""
    lines = []
    for name in names:
        if name in SPECS and name not in ALWAYS_MANUAL:
            spec = SPECS[name]
            opts = [k for k, c in spec.canonical.items() if k == c and spec.kinds[k] not in (DROP, DROP_VALUE)]
            lines.append(f"- {' '.join([name, *spec.prefix])}: {' '.join(opts)}")
    return "\n".join(lines)


def build_from_text(tool: str, command: str, project: dict, identity: dict) -> dict:
    try:
        argv = shlex.split(command or "")
    except ValueError as e:
        return {"status": "blocked", "reason": f"Comando no interpretable: {e}", "argv": [], "files": {}, "needs": []}
    return build(tool, argv, project, identity)
