"""Local web servers for the browser tests. They count connections, not only requests."""
import copy
import datetime
import http.server
import ipaddress
import ssl
import tempfile
import threading
from contextlib import closing
from pathlib import Path

_cert = None


def certificate() -> str:
    """Self-signed certificate for 127.0.0.1 and 127.0.0.2 (PEM with its key)."""
    global _cert
    if _cert is None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(65537, 2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "pruebas")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=2))
                .add_extension(x509.BasicConstraints(True, None), True)
                .add_extension(x509.SubjectAlternativeName(
                    [x509.IPAddress(ipaddress.ip_address(f"127.0.0.{n}")) for n in (1, 2)]), False)
                .sign(key, hashes.SHA256()))
        _cert = tempfile.TemporaryDirectory(prefix="pruebas-cert-")
        Path(_cert.name, "c.pem").write_bytes(
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    return str(Path(_cert.name, "c.pem"))


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _serve(self):
        site = self.server.site
        self.body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        site.hits.append(copy.copy(self))  # the handler is reused by the next request
        route = site.routes.get(self.path.split("?")[0], "ok")
        answer = route(self) if callable(route) else route
        status, headers, body = answer if isinstance(answer, tuple) else (200, {}, answer)
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        for k, v in {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(data)), **headers}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _serve


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self):
        got = super().get_request()
        self.site.conns += 1
        return got

    def finish_request(self, request, client):
        if self.tls:
            # The server closes the original socket, but TLS takes ownership of its fd.
            with closing(self.tls.wrap_socket(request, server_side=True)) as wrapped:
                return super().finish_request(wrapped, client)
        super().finish_request(request, client)

    def handle_error(self, *args):
        pass


class Site:
    """`routes`: path -> HTML, (status, headers, body) or a function of the request."""

    def __init__(self, routes=None, ip="127.0.0.1", tls=False):
        self.routes, self.hits, self.conns = routes or {}, [], 0
        self._server = _Server((ip, 0), _Handler)
        self._server.site, self._server.tls = self, None
        if tls:
            self._server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._server.tls.load_cert_chain(certificate())
        self.url = f"http{'s' if tls else ''}://{ip}:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, args=(0.05,), daemon=True).start()

    def paths(self, method=None):
        return [h.path for h in self.hits if h.path != "/favicon.ico" and method in (None, h.command)]

    def close(self):
        self._server.shutdown()
        self._server.server_close()


def redirect(where):
    return 302, {"Location": where}, ""
