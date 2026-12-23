"""The browser proxy lets nothing out of the scope. Local servers only.

Needs the browser environment: run with its Python (see requirements-navegador.txt).
"""
import asyncio
import base64
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import mitmproxy  # noqa: F401
    import playwright  # noqa: F401
    READY = True
except ImportError:
    READY = False
    if os.environ.get("NAVEGADOR_OBLIGATORIO") == "1":
        raise

if READY:
    from playwright.async_api import async_playwright

    from browser_worker import chromium, proxy
from tests.webs import Site, certificate, redirect  # noqa: E402

WORKER = "<script>new Worker(URL.createObjectURL(new Blob([\"fetch('%s',{mode:'no-cors'})\"])))</script>"


@unittest.skipUnless(READY, "el entorno del navegador no está instalado")
class ProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.events, self.asked = [], []

    def site(self, *args, **kw):
        site = Site(*args, **kw)
        self.addCleanup(site.close)
        return site

    async def start(self, sites, out=(), trusted=True, answer=True, **config):
        async def ask(request):
            self.asked.append(request)
            return answer
        self.config = {
            "token": "clave", "rate": 1000, "external": [], "manual": False,
            "in_scope": [{"type": "url", "value": s.url} for s in sites],
            "out_scope": [{"type": "url", "value": u} for u in out],
            "identity": {"user_agent": "Pruebas/1.0", "headers": ["X-Programa: ana"]}, **config}
        extra = {"ssl_verify_upstream_trusted_ca": certificate()} if trusted else {}
        self.master, self.port, self.spki = await proxy.start(
            self.config, ask, self.events.append, self.tmp.name, **extra)
        self.addAsyncCleanup(proxy.stop, self.master)

    async def browser(self):
        pw = await async_playwright().start()
        self.addAsyncCleanup(pw.stop)
        browser = await chromium.launch(pw, self.port, self.spki, visible=False)
        self.addAsyncCleanup(browser.close)
        return browser

    async def page(self, browser, account="A", token="clave"):
        return await (await chromium.new_context(browser, self.port, account, token)).new_page()

    async def visit(self, browser, url, wait=1.2):
        page = await self.page(browser)
        try:
            await page.goto(url, timeout=8000)
        except Exception as e:  # noqa: BLE001 - a blocked navigation is an expected end
            self.events.append({"type": "navigation", "error": str(e)[:200]})
        await asyncio.sleep(wait)
        await page.context.close()

    def raw(self, method, url, token="clave", headers=""):
        """One request sent straight to the proxy, as `curl -x` would."""
        import socket
        from urllib.parse import urlsplit
        auth = base64.b64encode(f"A:{token}".encode()).decode() if token is not None else None
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall((f"{method} {url} HTTP/1.1\r\nHost: {urlsplit(url).netloc}\r\nConnection: close\r\n"
                       + (f"Proxy-Authorization: Basic {auth}\r\n" if auth else "") + headers + "\r\n").encode())
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        return int(data.split()[1]) if data else 0

    def assertAllIdentified(self, sites):
        for site in sites:
            for hit in site.hits:
                self.assertEqual((hit.headers.get_all("User-Agent"), hit.headers.get_all("X-Programa")),
                                 (["Pruebas/1.0"], ["ana"]), hit.path)

    async def test_other_server_gets_zero_connections(self):
        cases = {}
        for name, html in {
            "redirect": None, "img": "<img src='OUT/img'>", "img_redirect": "<img src='/salta'>",
            "websocket": "<script>new WebSocket('OUT/ws'.replace('http','ws'))</script>",
            "preconnect": "<link rel=preconnect href='OUT'><link rel=prefetch href='OUT/p'>"
                          "<link rel=dns-prefetch href='OUT'>",
            "beacon": "<script>navigator.sendBeacon('OUT/b','x')</script>",
            "service_worker": "<script>navigator.serviceWorker.register('/sw.js')</script>",
            "popup": "<script>window.open('OUT/pop')</script>", "worker": WORKER % "OUT/w",
        }.items():
            out = self.site(ip="127.0.0.2")
            page = redirect(out.url + "/salto") if html is None else html.replace("OUT", out.url)
            inside = self.site({"/": page, "/salta": redirect(out.url + "/salto"), "/sw.js": (
                200, {"Content-Type": "application/javascript"}, f"fetch('{out.url}/sw',{{mode:'no-cors'}})")})
            cases[name] = (inside, out)
        await self.start([inside for inside, _ in cases.values()])
        browser = await self.browser()
        await asyncio.gather(*(self.visit(browser, inside.url + "/") for inside, _ in cases.values()))
        for name, (inside, out) in cases.items():
            with self.subTest(name):
                self.assertIn("/", inside.paths(), "the page did not even load")
                self.assertEqual(out.conns, 0)
        self.assertAllIdentified([inside for inside, _ in cases.values()])

    async def test_excluded_path_gets_zero_requests(self):
        cases = {}
        for name, html in {
            "script": "<script>location='/salta'</script>", "img": "<img src=/salta>",
            "frame": "<iframe src=/salta></iframe>", "popup": "<script>window.open('/salta')</script>",
            "fetch": "<script>fetch('/salta')</script>",
            "form": "<form action=/salta method=post></form><script>document.forms[0].submit()</script>",
            "worker": WORKER % "SELF/salta", "websocket":
                "<script>new WebSocket('SELF/pagos/ws'.replace('http','ws'))</script>",
        }.items():
            site = self.site({"/salta": redirect("/pagos/x")}, tls=True)
            site.routes["/"] = html.replace("SELF", site.url)
            cases[name] = site
        await self.start(cases.values(), out=[s.url + "/pagos" for s in cases.values()])
        browser = await self.browser()
        await asyncio.gather(*(self.visit(browser, s.url + "/") for s in cases.values()))
        for name, site in cases.items():
            with self.subTest(name):
                self.assertIn("/", site.paths(), "the page did not even load")
                if name != "websocket":
                    self.assertIn("/salta", site.paths(), "the redirect was not reached")
                self.assertEqual([p for p in site.paths() if p.startswith("/pagos")], [])
        self.assertAllIdentified(cases.values())

    async def test_wrong_or_missing_password_is_407(self):
        site = self.site()
        await self.start([site])
        for token in ("otra", None):
            self.assertEqual(await asyncio.to_thread(self.raw, "GET", site.url + "/", token), 407)
            self.assertEqual(await asyncio.to_thread(self.raw, "CONNECT", site.url[7:], token), 407)
        self.assertEqual(site.conns, 0)
        self.assertEqual(await asyncio.to_thread(self.raw, "GET", site.url + "/"), 200)
        self.assertNotIn("Proxy-Authorization", site.hits[0].headers)

    async def test_host_header_cannot_point_somewhere_else(self):
        site, out = self.site(), self.site(ip="127.0.0.2")
        await self.start([site])
        fake = f"Host: {out.url[7:]}\r\n"
        await asyncio.to_thread(self.raw, "GET", site.url + "/", "clave", fake)
        await asyncio.to_thread(self.raw, "GET", out.url + "/", "clave", f"Host: {site.url[7:]}\r\n")
        self.assertEqual((site.conns, out.conns), (0, 0))

    async def test_invalid_upstream_certificate_is_refused(self):
        site = self.site(tls=True)
        await self.start([site], trusted=False)
        await self.visit(await self.browser(), site.url + "/", wait=0.3)
        self.assertEqual(site.hits, [])
        self.assertIn("bad_certificate", [e["type"] for e in self.events])

    async def test_external_host_only_get_without_program_headers(self):
        cdn, bad = self.site(ip="127.0.0.2"), self.site(ip="127.0.0.2")
        site = self.site({"/": f"<img src='{cdn.url}/logo'><img src='{bad.url}/x'><iframe src='{cdn.url}/marco'></iframe>"
                               f"<script>fetch('{cdn.url}/envio',{{method:'POST',body:'x',mode:'no-cors'}})</script>"})
        host = lambda s: s.url.split("//")[1]  # noqa: E731
        await self.start([site], out=[bad.url], external=[host(cdn), host(bad)])
        browser = await self.browser()
        await self.visit(browser, site.url + "/")
        await self.visit(browser, cdn.url + "/pagina")
        self.assertEqual(cdn.paths(), ["/logo"])
        self.assertNotIn("X-Programa", cdn.hits[0].headers)
        self.assertEqual(bad.conns, 0)

    async def test_blocked_hosts_are_reported(self):
        site = self.site({"/": "<img src='http://127.0.0.2:8009/x'>"})
        await self.start([site])
        await self.visit(await self.browser(), site.url + "/")
        self.assertIn("127.0.0.2:8009", [e.get("host") for e in self.events if e["type"] == "blocked"])

    async def test_refused_request_is_not_sent(self):
        site = self.site()
        await self.start([site], answer=False)
        self.assertEqual(await asyncio.to_thread(self.raw, "POST", site.url + "/x"), 403)
        self.assertEqual((site.conns, self.asked[0]["method"], self.asked[0]["account"]), (0, "POST", "A"))

    async def test_scope_is_checked_again_after_waiting(self):
        site = self.site()
        await self.start([site])
        gate = self.master.addons.get("gate")

        async def ask(_request):
            self.config["in_scope"].clear()
            return True
        gate.ask = ask
        self.assertEqual(await asyncio.to_thread(self.raw, "POST", site.url + "/x"), 403)
        self.assertEqual(site.conns, 0)

    async def test_rate(self):
        site = self.site()
        await self.start([site], rate=10)
        started = time.monotonic()
        await asyncio.gather(*(asyncio.to_thread(self.raw, "GET", site.url + "/") for _ in range(20)))
        self.assertGreaterEqual(time.monotonic() - started, 1.8)
        self.assertEqual(len(site.hits), 20)

    async def test_live_streams_are_not_held(self):
        def events(request):
            request.send_response(200)
            request.send_header("Content-Type", "text/event-stream")
            request.end_headers()
            request.wfile.write(b"data: hola\n\n")
            request.wfile.flush()
            time.sleep(4)
            raise ConnectionError
        site = self.site({"/": "<script>new EventSource('/e').onmessage=e=>document.title=e.data</script>", "/e": events})
        await self.start([site])
        page = await self.page(await self.browser())
        await page.goto(site.url + "/")
        await page.wait_for_function("document.title==='hola'", timeout=3000)

    async def test_closing_the_last_window_is_noticed(self):
        from browser_worker.actions import Browser
        site, closed = self.site(), []
        await self.start([site])
        pw = await async_playwright().start()
        self.addAsyncCleanup(pw.stop)
        browser = Browser(self.port, self.config, self.tmp.name, lambda: closed.append(1))
        await browser.open(pw, self.spki, visible=False)
        self.addAsyncCleanup(browser.close)
        await browser.act("abrir", {"url": site.url + "/"})
        await browser.act("cambiar_cuenta", {"account": "B"})
        await browser.act("abrir", {"url": site.url + "/"})
        await (await browser.page()).close()
        await asyncio.sleep(0.2)
        self.assertEqual(closed, [], "the window of account A is still open")
        browser.account = "anon"
        await (await browser.page()).close()
        await asyncio.sleep(0.2)
        self.assertEqual(closed, [1])

    async def test_dead_proxy_means_no_network(self):
        site = self.site()
        await self.start([site])
        page = await self.page(await self.browser())
        await page.goto(site.url + "/")
        await proxy.stop(self.master)
        before = site.conns
        try:
            await page.goto(site.url + "/otra", timeout=4000)
        except Exception:  # noqa: BLE001
            pass
        self.assertEqual((site.conns, "/otra" in site.paths()), (before, False))

    async def test_webrtc_and_webtransport_send_nothing(self):
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.connect(("192.0.2.1", 9))  # sends nothing: only tells our own address
            except OSError:
                self.skipTest("this machine has no network interface")
            address = probe.getsockname()[0]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind((address, 0))
        udp.setblocking(False)
        where = f"{address}:{udp.getsockname()[1]}"

        def received():
            count = 0
            try:
                while udp.recv(4096):
                    count += 1
            except BlockingIOError:
                return count
        leaks = {
            "WebRTC": """async where => {
                const p = new RTCPeerConnection({iceServers: [{urls: 'stun:' + where}]})
                p.createDataChannel('x'); await p.setLocalDescription(await p.createOffer())
                await new Promise(r => setTimeout(r, 1500)) }""",
            "WebTransport": """async where => {
                new WebTransport('https://' + where).ready.catch(() => {})
                await new Promise(r => setTimeout(r, 1500)) }"""}
        site = self.site()
        await self.start([site])
        pw = await async_playwright().start()
        self.addAsyncCleanup(pw.stop)
        for name, leak in leaks.items():
            with self.subTest(name):
                free = await pw.chromium.launch(executable_path=chromium.find())
                page = await free.new_page()
                await page.goto(site.url)
                await page.evaluate(leak, where)
                await free.close()
                self.assertGreater(received(), 0, "without protection it must leak, or this proves nothing")
                page = await self.page(await self.browser())
                await page.goto(site.url)
                await page.evaluate(leak, where)
                self.assertEqual(received(), 0)


    async def test_full_exchange_is_recorded(self):
        site = self.site({"/recibe": (201, {"Content-Type": "application/json"}, '{"ok":true}')})
        await self.start([site])
        payload = '{"x":"valor"}'
        headers = ("Content-Type: application/json\r\nCookie: sid=abc\r\n"
                   f"Content-Length: {len(payload)}\r\n\r\n{payload}")
        status = await asyncio.to_thread(self.raw, "POST", site.url + "/recibe", "clave", headers)
        self.assertEqual(status, 201)
        for _ in range(60):
            events = [e for e in self.events if e.get("type") == "request" and e.get("url", "").endswith("/recibe")]
            if events:
                break
            await asyncio.sleep(0.05)
        event = events[0]
        self.assertEqual((event["method"], event["status"], event["host"]),
                         ("POST", 201, "127.0.0.1"))
        headers_seen = {name: value for name, value in event["request_headers"]}
        self.assertEqual(headers_seen.get("Cookie"), "sid=abc")
        self.assertEqual(headers_seen.get("X-Programa"), "ana")
        self.assertNotIn("Proxy-Authorization", headers_seen)
        self.assertEqual(event["request_body"], payload)
        self.assertIn(["Content-Type", "application/json"], event["response_headers"])
        self.assertEqual(event["body"], '{"ok":true}')
        self.assertIsInstance(event["duration_ms"], int)
        self.assertGreaterEqual(event["duration_ms"], 0)


if __name__ == "__main__":
    unittest.main()
