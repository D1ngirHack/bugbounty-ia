"""The only way out for the browser: every request is checked against the scope here."""
import asyncio
import base64
import hashlib
import hmac
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from mitmproxy import http, options
from mitmproxy.tools.dump import DumpMaster

from app import scope

MAX_BODY = 20000
STREAM_OVER = 2_000_000
BLOCKED_HEADER = "x-bugbounty-bloqueado"  # tells the browser side that the refusal is ours
PAGES = ("document", "iframe", "frame", "object", "embed")


def _parse_cookie_header(raw: str) -> dict:
    out = {}
    for part in (raw or "").split(";"):
        if "=" in part:
            name, _, value = part.partition("=")
            out[name.strip()] = value.strip()
    return out


def _header_pairs(headers) -> list:
    """Headers as [[name, value], ...] keeping repeated names (Set-Cookie)."""
    try:
        items = list(headers.items(multi=True))
    except TypeError:
        items = list(headers.items())
    return [[str(name), str(value)] for name, value in items]


def _text_body(message, max_bytes: int = STREAM_OVER) -> str:
    """Text body of a request/response when it is small and textual; '' otherwise."""
    try:
        if len(message.raw_content or b"") > max_bytes:
            return ""
        kind = message.headers.get("Content-Type", "").lower()
        if any(t in kind for t in ("text/", "json", "xml", "javascript", "x-www-form-urlencoded")):
            return (message.get_text(strict=False) or "")[:MAX_BODY]
    except Exception:  # noqa: BLE001
        pass
    return ""


class Gate:
    """mitmproxy addon. `config` is read on every request, so changes apply at once."""
    name = "gate"

    def __init__(self, config: dict, ask, record):
        self.config, self.ask, self.record = config, ask, record
        self._accounts = {}   # connection id -> account
        self._approved = {}   # connection id -> (host, port) that may be opened
        self._next_slot = 0.0
        self._count = 0
        self.closed = False

    # ------------------------------------------------------------- who is asking
    def _account(self, headers):
        raw = headers.get("Proxy-Authorization", "")
        try:
            user, _, password = base64.b64decode(raw.removeprefix("Basic ")).decode().partition(":")
        except ValueError:
            return None
        return user if hmac.compare_digest(password.encode(), self.config["token"].encode()) else None

    def http_connect(self, flow):
        account = self._account(flow.request.headers)
        if account is None:
            flow.response = http.Response.make(407, b"", {"Proxy-Authenticate": 'Basic realm="navegador"'})
        else:
            self._accounts[flow.client_conn.id] = account

    def client_disconnected(self, client):
        self._accounts.pop(client.id, None)
        self._approved.pop(client.id, None)

    # ------------------------------------------------------------- what may go out
    def _verdict(self, flow) -> tuple:
        """('scope' | 'external' | '', reason)"""
        req, cfg = flow.request, self.config
        if self.closed:
            return "", "La sesión ha terminado."
        # The destination and the Host header must agree, and both are checked.
        if req.url != req.pretty_url:
            return "", "La cabecera Host no coincide con el destino."
        res = scope.check_target(req.url, cfg["in_scope"], cfg["out_scope"])
        if res["allowed"]:
            return "scope", ""
        if scope.external_match(req.url, cfg["external"]) and scope.not_excluded(req.url, cfg["out_scope"]):
            if req.method == "GET" and "upgrade" not in req.headers \
                    and req.headers.get("Sec-Fetch-Dest", "document") not in PAGES:
                return "external", ""
            return "", "De una web externa permitida solo se cargan recursos."
        return "", res["reason"]

    def _refuse(self, flow, account, reason, kind="blocked"):
        flow.metadata["bloqueado"] = True
        flow.response = http.Response.make(403, reason.encode(), {
            "Content-Type": "text/plain; charset=utf-8", BLOCKED_HEADER: reason.encode().hex()})
        self.record({"type": kind, "account": account, "method": flow.request.method, "url": flow.request.url,
                     "host": urlsplit(flow.request.url).netloc, "reason": reason})

    async def _wait_turn(self):
        now = time.monotonic()
        slot = max(now, self._next_slot)
        self._next_slot = slot + 1 / max(1, self.config["rate"])
        await asyncio.sleep(slot - now)

    async def request(self, flow):
        req = flow.request
        account = self._accounts.get(flow.client_conn.id) or self._account(req.headers)
        req.headers.pop("Proxy-Authorization", None)
        req.headers.pop("Proxy-Connection", None)
        if account is None:
            flow.response = http.Response.make(407, b"", {"Proxy-Authenticate": 'Basic realm="navegador"'})
            return
        kind, reason = self._verdict(flow)
        if not kind:
            return self._refuse(flow, account, reason)
        if kind == "scope":
            self._count += 1
            flow.metadata["id"], flow.metadata["account"] = self._count, account
            allowed = self.config["manual"] or await self.ask({
                "id": self._count, "account": account, "method": req.method, "url": req.url,
                "websocket": "upgrade" in req.headers,
                "override": req.headers.get("X-HTTP-Method-Override", "") or req.headers.get("X-Method-Override", ""),
                "content_type": req.headers.get("Content-Type", ""),
                "size": len(req.raw_content or b""),
                "body": (req.get_text(strict=False) or "")[:MAX_BODY]})
            if not allowed:
                return self._refuse(flow, account, "No se ha dado permiso.", "refused")
        await self._wait_turn()
        # Time has passed: the scope may have changed, or the page may be gone.
        if self._verdict(flow)[0] != kind:
            return self._refuse(flow, account, "El scope ha cambiado mientras esperaba.")
        if not flow.client_conn.connected:
            return flow.kill()
        if kind == "scope":
            identity = self.config["identity"]
            if identity.get("user_agent"):
                req.headers["User-Agent"] = identity["user_agent"]
            for line in identity.get("headers") or []:
                name, _, value = line.partition(":")
                req.headers[name.strip()] = value.strip()
        self._approved.setdefault(flow.client_conn.id, set()).add((req.host, req.port))
        if kind == "scope":
            raw = req.headers.get("cookie", "")
            if raw:
                self.record({"type": "cookies", "account": account, "host": req.host,
                             "cookies": _parse_cookie_header(raw), "source": "request"})

    # Second lock: whatever the protocol, no connection is opened without an approved request.
    def server_connect(self, data):
        if data.server.address not in self._approved.get(data.client.id, ()):
            data.server.error = "Destino no autorizado"

    def tcp_start(self, flow):
        flow.kill()

    def udp_start(self, flow):
        flow.kill()

    # ------------------------------------------------------------- what came back
    def responseheaders(self, flow):
        # Live streams and big files go straight through; holding them would hang the page.
        size = flow.response.headers.get("Content-Length", "0")
        kind = flow.response.headers.get("Content-Type", "")
        if kind.startswith(("text/event-stream", "video/", "audio/")) or (size.isdigit() and int(size) > STREAM_OVER):
            flow.response.stream = True

    def response(self, flow):
        if "id" in flow.metadata:
            try:
                set_cookies = flow.response.headers.get_all("set-cookie") or []
            except Exception:  # noqa: BLE001
                set_cookies = []
            jar = {}
            for line in set_cookies:
                pair = line.split(";", 1)[0]
                if "=" in pair:
                    name, _, value = pair.partition("=")
                    jar[name.strip()] = value.strip()
            if jar:
                self.record({"type": "cookies", "account": flow.metadata["account"],
                            "host": flow.request.host, "cookies": jar, "source": "set-cookie"})
        if "bloqueado" not in flow.metadata:
            flow.response.headers.pop(BLOCKED_HEADER, None)  # a web cannot pretend to be the proxy
        if "id" not in flow.metadata:
            return
        req, resp = flow.request, flow.response
        kind = resp.headers.get("Content-Type", "")
        text = not resp.stream and any(t in kind for t in ("text", "json", "xml", "javascript"))
        size = len(resp.raw_content or b"")
        if not size:
            declared = resp.headers.get("Content-Length", "")
            size = int(declared) if declared.isdigit() else 0
        try:
            start, end = req.timestamp_start, resp.timestamp_end
            duration_ms = max(0, int((end - start) * 1000)) if start and end else 0
        except Exception:  # noqa: BLE001
            duration_ms = 0
        flow.metadata["_grabado"] = True
        self.record({
            "type": "request", "id": flow.metadata["id"], "account": flow.metadata["account"],
            "method": req.method, "url": req.url, "host": req.host, "status": resp.status_code,
            "content_type": kind, "size": size,
            "location": resp.headers.get("Location", ""),
            "request_headers": _header_pairs(req.headers),
            "request_body": _text_body(req),
            "response_headers": _header_pairs(resp.headers),
            "body": (resp.get_text(strict=False) or "")[:MAX_BODY] if text else "",
            "duration_ms": duration_ms})

    def error(self, flow):
        """A connection that failed before answering (also part of the record)."""
        if "id" not in flow.metadata or flow.metadata.get("_grabado"):
            return
        err = getattr(flow, "error", None)
        msg = str(getattr(err, "msg", "") or err or "")
        flow.metadata["_grabado"] = True
        self.record({
            "type": "request", "id": flow.metadata["id"], "account": flow.metadata["account"],
            "method": flow.request.method, "url": flow.request.url, "host": flow.request.host,
            "status": 0, "content_type": "", "size": 0, "location": "",
            "request_headers": _header_pairs(flow.request.headers),
            "request_body": _text_body(flow.request),
            "response_headers": [], "body": "", "duration_ms": 0, "error": msg[:300]})

    def tls_failed_server(self, data):
        self.record({"type": "bad_certificate", "host": ":".join(map(str, data.conn.address or ())),
                     "reason": data.conn.error or ""})


async def start(config: dict, ask, record, confdir: str, **extra) -> tuple:
    """Returns (master, port, spki). `spki` identifies this session's own authority."""
    master = DumpMaster(options.Options(listen_host="127.0.0.1", listen_port=0, confdir=confdir),
                        with_termlog=False, with_dumper=False)
    # Lazy: nothing is opened before the request has been approved.
    master.options.update(connection_strategy="lazy", upstream_cert=False, http2=False, http3=False,
                          rawtcp=False, onboarding=False, **extra)
    master.addons.add(Gate(config, ask, record))
    master.task = asyncio.create_task(master.run())
    server = master.addons.get("proxyserver")
    for _ in range(200):
        if server.listen_addrs():
            break
        if master.task.done():
            master.task.result()
        await asyncio.sleep(0.05)
    else:
        raise RuntimeError("El proxy del navegador no arranca.")
    cert = x509.load_pem_x509_certificate(Path(confdir, "mitmproxy-ca-cert.pem").read_bytes())
    key = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return master, server.listen_addrs()[0][1], base64.b64encode(hashlib.sha256(key).digest()).decode()


async def stop(master):
    master.addons.get("gate").closed = True  # connections already open must not be reused
    if not master.task.done():
        master.shutdown()
        await asyncio.wait([master.task], timeout=5)
