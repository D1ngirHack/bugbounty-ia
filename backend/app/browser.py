"""Browser sessions: opens the worker, decides permissions and keeps the record.

The worker (browser_worker/) runs in its own Python environment and holds both the browser and
the proxy. It asks here before letting any request out.
"""
import asyncio
import hmac
import json
import os
import re
import secrets
import shutil
import string
import sys
import tempfile
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from browser_worker import chromium

from . import browser_rules as rules
from . import db, llm, runner, scope

BACKEND = Path(__file__).resolve().parent.parent
ENV_DIR = BACKEND / ".venv-navegador"
CAPTURES_DIR = db.DATA_DIR / "navegador"
PERMISSION_SECONDS = 600
START_SECONDS = 60
CALL_SECONDS = 90
LINE = 32_000_000
OPEN = ("opening", "running", "paused", "manual")

SENSITIVE_HEADER_RE = re.compile(r"^(?:set-)?cookie$|^(?:proxy-)?authorization$|^x-[\w-]*token$", re.I)
SENSITIVE_FIELD_RE = re.compile(
    r"(?i)([\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|session_?id)[\w.-]*\s*=\s*)[^&\s]*")


def _mask_fields(text: str) -> str:
    """Hide values of password/token-like form fields before storing traffic."""
    return SENSITIVE_FIELD_RE.sub(rf"\1{rules.HIDDEN}", text or "")


_sessions = {}  # session id -> Session


class Closed(Exception):
    """The session has ended; the message says why."""


class InstallError(Exception):
    pass


class MissingData(Exception):
    def __init__(self, missing: list):
        super().__init__("Falta un dato que el programa exige: " + ", ".join(m["label"] for m in missing))
        self.missing = missing


REQUIREMENTS = BACKEND / "requirements-navegador.txt"


def python_path() -> Path:
    return ENV_DIR / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def VENV_CMD(env: Path) -> list:
    return [sys.executable, "-m", "venv", str(env)]


def _marker() -> Path:
    return ENV_DIR / ".listo"


def _dir_size_mb(path: Path) -> int:
    try:
        return round(sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) / 1_000_000)
    except OSError:
        return 0


async def _run(argv: list, **kw) -> int:
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.STDOUT, **kw)
    out, _ = await proc.communicate()
    if proc.returncode != 0:
        _run.last_output = (out or b"").decode(errors="replace")[-2000:]
    return proc.returncode


_run.last_output = ""


def install_status() -> dict:
    return {"installed": _marker().exists() and python_path().exists(),
            "chromium": bool(chromium.find()) or _marker().exists(),
            "size_mb": _dir_size_mb(ENV_DIR), "can_show_window": can_show_window()}


async def install() -> dict:
    """Create the browser environment. Idempotent; the marker is written only when everything worked."""
    marker = _marker()
    if marker.exists():
        marker.unlink()
    ENV_DIR.mkdir(parents=True, exist_ok=True)
    steps = [VENV_CMD(ENV_DIR),
             [str(python_path()), "-m", "pip", "install", "-q", "-r", str(REQUIREMENTS)]]
    if not chromium.find():
        steps.append([str(python_path()), "-m", "playwright", "install", "chromium"])
    for argv in steps:
        if await _run(argv) != 0:
            raise InstallError("No se pudo instalar el navegador. " + (getattr(_run, "last_output", "") or "")[-500:])
    marker.write_text("ok")
    return install_status()


def can_show_window() -> bool:
    if os.name == "nt" or sys.platform == "darwin":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


class Session:
    def __init__(self, scan: dict, project: dict, identity: dict):
        self.scan_id, self.project_id = scan["id"], project["id"]
        self.config = {
            "token": secrets.token_urlsafe(24), "in_scope": project["in_scope"], "out_scope": project["out_scope"],
            "rate": project.get("rate_limit") or 10, "identity": identity, "external": [], "manual": False}
        self.id = db.insert("browser_sessions", {"scan_id": self.scan_id, "project_id": self.project_id})["id"]
        self.visible = can_show_window()
        self.closed, self.reason = asyncio.Event(), ""
        self.granted, self.denied = set(), set()
        self.waiting = {}   # pattern -> {"id", "held": [(request, future)], "timer"}
        self.calls, self.blocked = {}, {}
        self.proc = self.writer = self.server = None
        self.tasks = set()
        self.workdir = tempfile.mkdtemp(prefix="bugbounty-nav-")

    # ------------------------------------------------------------- opening and closing
    @classmethod
    async def open(cls, scan_id: str) -> "Session":
        scan = db.get("scans", scan_id)
        project = db.row_out(db.get("projects", scan["project_id"]))
        identity = llm.program_identity(project, llm.get_settings())
        if identity["missing"]:
            raise MissingData(identity["missing"])
        session = cls(scan, project, {k: identity[k] for k in ("user_agent", "headers")})
        _sessions[session.id] = session
        try:
            await session._start()
        except BaseException as e:
            await session.close(str(e) or "No se pudo abrir el navegador.", "error")
            raise
        return session

    async def _start(self):
        key = secrets.token_urlsafe(24)
        connected = asyncio.get_running_loop().create_future()

        async def hello(reader, writer):
            try:
                line = json.loads(await asyncio.wait_for(reader.readline(), 10))
                if connected.done() or not hmac.compare_digest(str(line.get("token")).encode(), key.encode()):
                    raise ValueError
                connected.set_result((reader, writer))
            except (ValueError, AttributeError, asyncio.TimeoutError, ConnectionError):
                writer.close()

        self.server = await asyncio.start_server(hello, "127.0.0.1", 0, limit=LINE)
        captures = CAPTURES_DIR / self.id
        captures.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "BROWSER_TOKEN": key, "TMPDIR": self.workdir, "TEMP": self.workdir, "TMP": self.workdir,
               "PYTHONDONTWRITEBYTECODE": "1"}
        self.log = open(Path(self.workdir, "registro.txt"), "wb")
        self.proc = await asyncio.create_subprocess_exec(
            str(python_path()), "-m", "browser_worker", str(self.server.sockets[0].getsockname()[1]), self.workdir,
            str(captures), cwd=str(BACKEND), env=env, stdin=asyncio.subprocess.DEVNULL, stdout=self.log,
            stderr=self.log, **runner._spawn_options())
        exited = asyncio.create_task(runner._exited(self.proc))
        await asyncio.wait([exited, connected], timeout=START_SECONDS, return_when=asyncio.FIRST_COMPLETED)
        exited.cancel()
        self.server.close()
        if not connected.done():
            raise Closed("El navegador no arranca. " + self._last_log())
        reader, self.writer = connected.result()
        self._send({"type": "start", "config": self.config, "visible": self.visible})
        ready = asyncio.get_running_loop().create_future()
        self._spawn(self._listen(reader, ready))
        await asyncio.wait_for(ready, START_SECONDS)
        self._set_status("running")

    def _last_log(self) -> str:
        try:
            lines = Path(self.workdir, "registro.txt").read_text(errors="replace").strip().splitlines()
            return lines[-1][:300] if lines else ""
        except OSError:
            return ""

    def _spawn(self, coro):
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def _send(self, message: dict):
        if self.writer and not self.writer.is_closing():
            self.writer.write(json.dumps(message).encode() + b"\n")

    def _set_status(self, status: str, reason: str = ""):
        db.update("browser_sessions", self.id, {"status": status, "reason": reason})

    async def _listen(self, reader, ready):
        reason = "El navegador se ha cerrado inesperadamente."
        try:
            while line := await reader.readline():
                message = json.loads(line)
                kind = message["type"]
                if kind == "ready":
                    ready.set_result(True)
                elif kind == "failed":
                    reason = message["reason"]
                elif kind == "result":
                    call = self.calls.pop(message["id"], None)
                    if call and not call.done():
                        call.set_result(message["result"])
                elif kind == "window_closed":
                    self._spawn(self.close("Has cerrado la ventana del navegador."))
                elif kind == "ask":
                    self._decide(message["request"])
                elif kind == "event":
                    self._record(message["event"])
        except (ConnectionError, ValueError):
            pass
        if not ready.done():
            ready.set_exception(Closed(reason))
        elif not self.closed.is_set():
            self._spawn(self.close(reason, "error"))

    async def close(self, reason: str, status: str = "closed"):
        """Always leaves the worker and its browser closed. Safe to call twice."""
        if self.closed.is_set():
            return
        self.closed.set()
        self.reason = reason
        for pattern in list(self.waiting):
            self._settle(pattern, "expired", lambda _r: False)
        self._send({"type": "close"})
        try:
            if self.proc:
                try:
                    await asyncio.wait_for(runner._exited(self.proc), 5)
                except asyncio.TimeoutError:
                    pass
        finally:
            if self.proc:
                await runner.terminate(self.proc)
                self.proc._transport.close()
                self.log.close()
            if self.server:
                self.server.close()
            if self.writer:
                self.writer.close()
            for call in self.calls.values():
                if not call.done():
                    call.set_exception(Closed(reason))
            for _ in range(20):  # Chromium may take a moment to release its files
                shutil.rmtree(self.workdir, ignore_errors=True)
                if not os.path.exists(self.workdir):
                    break
                await asyncio.sleep(0.1)
            _sessions.pop(self.id, None)
            db.update("browser_sessions", self.id, {
                "status": status, "reason": self.clean(reason), "finished_at": db.now()})

    # ------------------------------------------------------------- acting
    async def call(self, action: str, **args) -> dict:
        if self.closed.is_set():
            raise Closed(self.reason)
        number = secrets.token_hex(6)
        self.calls[number] = asyncio.get_running_loop().create_future()
        self._send({"type": "call", "id": number, "action": action, "args": args})
        try:
            while True:
                try:
                    return await asyncio.wait_for(asyncio.shield(self.calls[number]), CALL_SECONDS)
                except asyncio.TimeoutError:
                    # A request held for the person's permission is not a page that stopped answering:
                    # keep waiting until the permission is settled (it expires on its own).
                    if not self.waiting:
                        return {"ok": False, "reason": "La página no responde."}
        finally:
            self.calls.pop(number, None)

    async def set_manual(self, manual: bool):
        """The person takes or gives back control. The scope keeps applying."""
        self.config["manual"] = manual
        self._send({"type": "config", "config": {"manual": manual}})
        self._set_status("manual" if manual else "running")

    async def allow_external(self, host: str) -> str:
        """Let pages load resources from another host, only in this session. Returns the problem, if any."""
        given, host = host.strip(), scope.external_key(host)
        project = db.row_out(db.get("projects", self.project_id))
        if not host or not scope.not_excluded(f"https://{host}/", project["out_scope"]):
            return f"«{given}» está excluido del scope o no es un dominio válido."
        if host not in self.config["external"]:
            self.config["external"].append(host)
        self.blocked.pop(given, None)
        self.blocked.pop(host, None)
        self._send({"type": "config", "config": {"external": self.config["external"]}})
        db.update("browser_sessions", self.id, {"external": self.config["external"], "blocked": self.blocked})
        return ""

    # ------------------------------------------------------------- permissions
    def _answer(self, request: dict, allow: bool):
        # The project is read again every time, so scope changes apply at once.
        project = db.row_out(db.get("projects", self.project_id)) or {"in_scope": [], "out_scope": []}
        self._send({"type": "answer", "id": request["id"], "allow": allow, "config": {
            "in_scope": project["in_scope"], "out_scope": project["out_scope"],
            "rate": project.get("rate_limit") or 10}})

    def _decide(self, request: dict):
        verdict = rules.decide(request["method"], request["url"], request["body"], request["websocket"],
                               request.get("override", ""))
        if verdict == "free":
            return self._answer(request, True)
        pattern = rules.pattern(request["method"], request["url"], request["body"])
        if verdict == "never" or pattern in self.denied:
            self._answer(request, False)
            return self.log_action("", request["account"], request["method"] + " " + request["url"], "",
                                   verdict if verdict == "never" else "denied",
                                   "La app nunca paga ni borra." if verdict == "never" else "Ya dijiste que no.")
        whole = request["size"] <= rules.MAX_BODY_SHOWN  # what is not seen whole cannot be covered in advance
        if pattern in self.granted and whole:
            return self._answer(request, True)
        if pattern in self.waiting:
            entry = self.waiting[pattern]
            entry["held"].append(request)
            db.update("browser_permissions", entry["id"], {"count": len(entry["held"])})
            return
        self._request_permission(pattern, [request])

    def _request_permission(self, pattern: str, held: list):
        expires = datetime.now(timezone.utc) + timedelta(seconds=PERMISSION_SECONDS)
        row = db.insert("browser_permissions", {
            "session_id": self.id, "account": held[0]["account"], "pattern": self.clean(pattern),
            "request": rules.summary(held[0], self.secrets()), "count": len(held), "expires_at": expires.isoformat()})
        self.waiting[pattern] = {"id": row["id"], "held": held, "timer": asyncio.get_running_loop().call_later(
            PERMISSION_SECONDS, self._expire, pattern)}

    def _settle(self, pattern: str, status: str, allow):
        entry = self.waiting.pop(pattern)
        entry["timer"].cancel()
        db.update("browser_permissions", entry["id"], {"status": status, "answered_at": db.now()})
        for request in entry["held"]:
            self._answer(request, allow(request))

    def _expire(self, pattern: str):
        if pattern in self.waiting:
            self._settle(pattern, "expired", lambda _r: False)
            self._set_status("paused", "No hubo respuesta a un permiso.")

    def answer(self, permission_id: str, choice: str) -> bool:
        pattern = next((p for p, e in self.waiting.items() if e["id"] == permission_id), None)
        if pattern is None:
            return False
        if choice == "session":
            self.granted.add(pattern)
            self._settle(pattern, "allowed", lambda _r: True)
        elif choice == "once":
            # Only what was shown: anything different is asked again.
            held = self.waiting[pattern]["held"]
            shown = [r for r in held if (r["url"], r["body"], r["account"]) ==
                     (held[0]["url"], held[0]["body"], held[0]["account"])]
            rest = [r for r in held if r not in shown]
            self.waiting[pattern]["held"] = shown
            self._settle(pattern, "allowed", lambda _r: True)
            if rest:
                self._request_permission(pattern, rest)
        else:
            self.denied.add(pattern)
            self._settle(pattern, "denied", lambda _r: False)
        return True

    # ------------------------------------------------------------- record
    def secrets(self) -> list:
        return [a["password"] for a in accounts(self.project_id) if a["password"]]

    def clean(self, text: str) -> str:
        return rules.redact(text or "", self.secrets())

    def log_action(self, action, account, detail, motive, status, result) -> dict:
        return db.insert("browser_actions", {
            "session_id": self.id, "action": action, "account": account, "detail": self.clean(detail)[:1000],
            "motive": self.clean(motive)[:1000], "status": status, "result": self.clean(result)[:2000]})

    def _record(self, event: dict):
        kind = event["type"]
        if kind == "request":
            url = _mask_fields(self.clean(str(event.get("url") or "")))
            host = str(event.get("host") or "") or urlsplit(url).netloc

            def headers_json(value) -> str:
                pairs = []
                for item in value or []:
                    try:
                        name, val = str(item[0]), str(item[1])
                    except (TypeError, IndexError, KeyError):
                        continue
                    if SENSITIVE_HEADER_RE.match(name.strip()):
                        val = rules.HIDDEN
                    pairs.append([self.clean(name), self.clean(val)])
                return json.dumps(pairs, ensure_ascii=False)

            try:
                duration_ms = int(event.get("duration_ms") or 0)
            except (TypeError, ValueError):
                duration_ms = 0
            db.insert("browser_requests", {
                "session_id": self.id, "num": event["id"], "account": event["account"], "method": event["method"],
                "url": url[:2000], "host": self.clean(host)[:255], "status": event["status"],
                "content_type": str(event.get("content_type") or "")[:100],
                "size": int(event.get("size") or 0),
                "location": self.clean(event.get("location") or "")[:2000],
                "body": _mask_fields(self.clean(event.get("body") or ""))[:20000],
                "request_headers": headers_json(event.get("request_headers"))[:20000],
                "request_body": _mask_fields(self.clean(str(event.get("request_body") or "")))[:20000],
                "response_headers": headers_json(event.get("response_headers"))[:20000],
                "duration_ms": duration_ms,
                "error": self.clean(str(event.get("error") or ""))[:500]})
        elif kind == "cookies":
            _store_browser_cookies(self.project_id, self.id, event)
        elif kind == "blocked":
            host = event["host"]
            if host in self.blocked or len(self.blocked) < 50:
                self.blocked[host] = self.blocked.get(host, 0) + 1
                db.update("browser_sessions", self.id, {"blocked": self.blocked})
        elif kind == "bad_certificate":
            self.log_action("", "", event["host"], "", "error", "El certificado de la web no es válido. No se continúa.")


# --------------------------------------------------------------------- test accounts
NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,20}")
FIELDS = {"correo": "email", "email": "email", "usuario": "username", "contraseña": "password", "contrasena": "password"}
MARK_RE = re.compile(r"\{\{\s*cuenta\.([A-Za-z0-9_-]+)\.(\w+)\s*\}\}")


def accounts(project_id: str, reveal: bool = True) -> list:
    """The project's test accounts. With reveal, passwords come decrypted (for filling them in)."""
    rows = db.query("SELECT * FROM accounts WHERE project_id = ? ORDER BY rowid", (project_id,))
    if reveal:
        for row in rows:
            row["password"] = db.unseal(row["password"])
    return rows



class InvalidAccountName(ValueError):
    pass


def name_problem(project_id: str, name: str, account_id: str = "") -> str:
    if not NAME_RE.fullmatch(name) or name.lower() == "anon":
        return "El nombre de la cuenta debe tener entre 1 y 20 letras, números o guiones, por ejemplo «A»."
    if db.query_one(
        "SELECT 1 FROM accounts WHERE project_id = ? AND name = ? COLLATE NOCASE AND id != ? LIMIT 1",
        (project_id, name, account_id),
    ):
        return f"Ya hay una cuenta «{name}» en este proyecto."
    return ""


def new_password() -> str:
    letters = string.ascii_letters + string.digits
    while True:
        password = "".join(secrets.choice(letters) for _ in range(18)) + secrets.choice("!#*-_") + secrets.choice(string.digits)
        if any(c.islower() for c in password) and any(c.isupper() for c in password):
            return password


def account_email(project: dict, name: str) -> str:
    """The address the program demands or, without one, the person's test address with +alias."""
    settings = llm.get_settings()
    rules_ = llm.platform_rules_for(project.get("platform") or "", settings)
    alias = unicodedata.normalize("NFD", f"{project['name'][:30]}-{name}").encode("ascii", "ignore").decode().lower()
    alias = re.sub(r"[^a-z0-9]+", "-", alias).strip("-")
    pattern = rules_.get("email") or ""
    if not pattern:
        user, at, host = (settings.get("test_email") or "").strip().partition("@")
        pattern = f"{user}+[alias]@{host}" if user and at and host else ""
    email = pattern.replace("[alias]", alias).replace(
        "[username]", rules_.get("username") or settings.get("author") or "[username]")
    return email if re.fullmatch(r"[^\s\[\]@]+@[^\s\[\]@]+", email) else ""


def new_account(project: dict, name: str, **data) -> dict:
    if problem := name_problem(project["id"], name):
        raise InvalidAccountName(problem)
    data = {"email": account_email(project, name), **data}
    data["password"] = db.seal(data.get("password") or new_password())
    return db.insert("accounts", {**data, "project_id": project["id"], "name": name})


def fill(text: str, known: list) -> tuple:
    """Replace {{cuenta.A.correo}} marks. Returns (text, whether it is a password)."""
    secret = False

    def value(match):
        nonlocal secret
        account = next((a for a in known if a["name"].lower() == match[1].lower()), None)
        field = FIELDS.get(match[2].lower())
        if not account or not field or not account[field]:
            raise ValueError(f"No existe el dato {match[0]}.")
        secret = secret or field == "password"
        return account[field]

    filled = MARK_RE.sub(value, text)
    if "{{" in MARK_RE.sub("", text):
        raise ValueError("Marcador desconocido. Usa {{cuenta.A.correo}}, {{cuenta.A.usuario}} o {{cuenta.A.contraseña}}.")
    if secret and MARK_RE.sub("", text).strip():
        raise ValueError("La contraseña debe ir sola, sin más texto.")
    return filled, secret


# --------------------------------------------------------------------- for the rest of the app
def get(session_id: str):
    return _sessions.get(session_id)


def of_scan(scan_id: str):
    return next((s for s in _sessions.values() if s.scan_id == scan_id), None)


def answer(permission_id: str, choice: str) -> bool:
    """`choice`: once, session or no. False when it was no longer waiting."""
    return any(s.answer(permission_id, choice) for s in list(_sessions.values()))


def view(scan_id: str):
    """The last session of a scan, as the screen shows it."""
    row = db.row_out(db.query_one(
        "SELECT * FROM browser_sessions WHERE scan_id = ? ORDER BY rowid DESC LIMIT 1", (scan_id,)))
    if not row:
        return None
    row["actions"] = db.query("SELECT * FROM browser_actions WHERE session_id = ? ORDER BY rowid", (row["id"],))
    row["permissions"] = [db.row_out(p) for p in db.query(
        "SELECT * FROM browser_permissions WHERE session_id = ? AND status = 'waiting' ORDER BY rowid", (row["id"],))]
    row["requests_count"] = db.query_one(
        "SELECT COUNT(*) c FROM browser_requests WHERE session_id = ?", (row["id"],))["c"]
    live = _sessions.get(row["id"])
    row["visible"] = bool(live and live.visible)
    return row


def delete_scan_data(scan_id: str):
    for row in db.query("SELECT id FROM browser_sessions WHERE scan_id = ?", (scan_id,)):
        for table in ("actions", "requests", "permissions"):
            db.execute(f"DELETE FROM browser_{table} WHERE session_id = ?", (row["id"],))
        shutil.rmtree(CAPTURES_DIR / row["id"], ignore_errors=True)
    db.execute("DELETE FROM browser_sessions WHERE scan_id = ?", (scan_id,))


def mark_interrupted():
    """After a restart no session can still be open."""
    marks = ", ".join("?" for _ in OPEN)
    db.execute(f"UPDATE browser_sessions SET status = 'interrupted', reason = 'La app se cerró.', finished_at = ? "
               f"WHERE status IN ({marks})", (db.now(), *OPEN))
    db.execute("UPDATE browser_permissions SET status = 'expired' WHERE status = 'waiting'")


async def close_all():
    await asyncio.gather(*(s.close("La app se ha cerrado.", "interrupted") for s in list(_sessions.values())))


# --------------------------------------------------------------------- session cookies

def _store_browser_cookies(project_id: str, session_id: str, event: dict) -> None:
    """Guarda/fusiona las cookies vistas por el navegador para una cuenta y host."""
    import json as _json
    account = str(event.get("account") or "").strip()
    host = str(event.get("host") or "").strip().lower()
    incoming = event.get("cookies") or {}
    if not account or not host or not isinstance(incoming, dict) or not incoming:
        return
    row = db.query_one(
        "SELECT id, cookies FROM browser_cookies WHERE project_id = ? AND account = ? AND host = ?",
        (project_id, account, host))
    try:
        current = _json.loads(row["cookies"]) if row else {}
    except (TypeError, ValueError):
        current = {}
    merged = {**current, **{str(k): str(v) for k, v in incoming.items()}}
    data = _json.dumps(merged, ensure_ascii=False)
    now_ts = db.now()
    if row:
        db.execute("UPDATE browser_cookies SET cookies = ?, session_id = ?, updated_at = ? WHERE id = ?",
                   (data, session_id, now_ts, row["id"]))
    else:
        db.insert("browser_cookies", {
            "id": db.new_id(), "project_id": project_id, "session_id": session_id,
            "account": account, "host": host, "cookies": data,
            "created_at": now_ts, "updated_at": now_ts,
        })


def export_project_sessions(project_id: str) -> dict:
    """Copia las cookies capturadas por el navegador a las sesiones A/B del proyecto.

    Elige, por orden de número de cookies, la cuenta con más cookies como A
    (atacante) y la siguiente como B (víctima). Devuelve un resumen.
    """
    import json as _json
    rows = db.query(
        "SELECT account, host, cookies FROM browser_cookies WHERE project_id = ? "
        "ORDER BY updated_at DESC", (project_id,))
    per_account = {}
    for r in rows:
        try:
            jar = _json.loads(r["cookies"] or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(jar, dict) or not jar:
            continue
        acc = r["account"]
        if acc not in per_account or len(jar) > len(per_account[acc]["cookies"]):
            per_account[acc] = {"host": r["host"], "cookies": jar}
    ranked = sorted(per_account.items(), key=lambda kv: len(kv[1]["cookies"]), reverse=True)
    if not ranked:
        return {"ok": False, "reason": "El navegador no ha capturado cookies todavía."}
    now_ts = db.now()
    a = ranked[0]
    b = ranked[1] if len(ranked) > 1 else None
    data = {
        "cookies": a[1]["cookies"], "headers": {},
        "cookies_b": (b[1]["cookies"] if b else {}), "headers_b": {},
    }
    row = db.query_one("SELECT id FROM project_sessions WHERE project_id = ?", (project_id,))
    if row:
        db.execute(
            "UPDATE project_sessions SET cookies = ?, cookies_b = ?, updated_at = ? WHERE project_id = ?",
            (_json.dumps(data["cookies"], ensure_ascii=False),
             _json.dumps(data["cookies_b"], ensure_ascii=False), now_ts, project_id))
    else:
        db.insert("project_sessions", {
            "id": db.new_id(), "project_id": project_id, "name": "",
            "cookies": _json.dumps(data["cookies"], ensure_ascii=False),
            "headers": "{}",
            "cookies_b": _json.dumps(data["cookies_b"], ensure_ascii=False),
            "headers_b": "{}", "created_at": now_ts, "updated_at": now_ts,
        })
    db.log_exploration(project_id, "browser_cookies", "exported",
                       f"A={a[0]} ({len(a[1]['cookies'])} cookies, {a[1]['host']})"
                       + (f" · B={b[0]} ({len(b[1]['cookies'])} cookies)" if b else " · B vacía"))
    binfo = {"account": b[0], "host": b[1]["host"], "count": len(b[1]["cookies"])} if b else None
    return {"ok": True,
            "a": {"account": a[0], "host": a[1]["host"], "count": len(a[1]["cookies"])},
            "b": binfo}
