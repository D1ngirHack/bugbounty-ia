"""Reading pages and acting on them. Local sites only."""
import io
import os
import signal
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image  # noqa: E402

from app import browser, db  # noqa: E402
from tests.browser_base import BrowserCase, alive  # noqa: E402

SHOP = """<title>Tienda</title><h1>Hola</h1><a href="/ayuda">Ayuda</a>
<form action="/buscar"><label for=q>Buscar</label><input id=q name=q>
<select name=orden aria-label=Orden><option value=1>Precio<option value=2>Nombre</select>
<input type=checkbox id=c name=ofertas><label for=c>Solo ofertas</label><button>Ir</button></form>
<a href="/oculto" style="display:none">Oculto</a>"""


class ActionTests(BrowserCase):
    async def look(self, url=None):
        if url:
            done = await self.session.call("abrir", url=url)
            self.assertTrue(done["ok"], done)
        self.seen = await self.session.call("mirar")
        self.assertTrue(self.seen["ok"], self.seen)
        return self.seen

    def n(self, label):
        for e in self.seen["elements"]:
            if label in e["label"]:
                return e["n"]
        self.fail(f"«{label}» not in {self.seen['elements']}")

    async def act(self, name, label=None, **args):
        if label is not None:
            args["element"] = self.n(label)
        return await self.session.call(name, **args)

    async def test_reads_types_chooses_and_submits(self):
        site = self.site({"/": SHOP, "/buscar": "<h1>Resultados</h1>"})
        await self.open(site)
        seen = await self.look(site.url + "/")
        self.assertEqual((seen["title"], seen["url"]), ("Tienda", site.url + "/"))
        self.assertIn("Hola", seen["text"])
        self.assertNotIn("Oculto", str(seen["elements"]))
        self.assertEqual([e["kind"] for e in seen["elements"]], ["enlace", "campo", "lista", "casilla", "botón"])
        self.assertTrue((await self.act("escribir", "Buscar", text="zapato rojo"))["ok"])
        self.assertTrue((await self.act("elegir", "Orden", text="Nombre"))["ok"])
        self.assertTrue((await self.act("elegir", "Solo ofertas"))["ok"])
        self.assertTrue((await self.act("pulsar", "Ir"))["ok"])
        self.assertIn("Resultados", (await self.look())["text"])
        self.assertEqual(site.paths()[-1], "/buscar?q=zapato+rojo&orden=2&ofertas=on")
        await self.act("atras")
        self.assertEqual((await self.look())["title"], "Tienda")

    async def test_enter_submits_a_form_without_button(self):
        site = self.site({"/": "<form action=/buscar><input name=q aria-label=Buscar></form>"})
        await self.open(site)
        await self.look(site.url + "/")
        await self.act("escribir", "Buscar", text="hola\n")
        await self.until(lambda: "/buscar?q=hola" in site.paths())

    async def test_frames_and_shadow_dom(self):
        site = self.site({
            "/": "<iframe src=/marco></iframe><div id=h></div><script>document.getElementById('h')"
                 ".attachShadow({mode:'open'}).innerHTML='<button onclick=\"location=`/sombra`\">En sombra</button>'</script>",
            "/marco": "<button onclick=\"parent.location='/desde-marco'\">En marco</button>"})
        await self.open(site)
        await self.look(site.url + "/")
        self.assertTrue(self.n("En sombra"))
        self.assertTrue((await self.act("pulsar", "En marco"))["ok"])
        await self.until(lambda: "/desde-marco" in site.paths())

    async def test_links_in_a_new_tab_are_followed(self):
        site = self.site({"/": "<a href=/nueva target=_blank>Abrir</a>", "/nueva": "<title>Nueva</title>"})
        await self.open(site)
        await self.look(site.url + "/")
        await self.act("pulsar", "Abrir")
        self.assertEqual((await self.look())["title"], "Nueva")

    async def test_unknown_action_or_stale_element_is_rejected(self):
        site = self.site({"/": SHOP})
        await self.open(site)
        await self.look(site.url + "/")
        for done in (await self.session.call("evaluar", text="1"), await self.act("pulsar", element=99),
                     await self.act("pulsar", element="uno"), await self.act("pulsar"),
                     await self.act("escribir", "Ayuda", text="x"), await self.act("abrir", url="javascript:alert(1)"),
                     await self.act("abrir", url="file:///etc/passwd")):
            self.assertFalse(done["ok"])
            self.assertTrue(done["reason"])
        await self.session.call("abrir", url=site.url + "/otra")
        self.assertFalse((await self.act("pulsar", "Ayuda"))["ok"])
        self.assertNotIn("/ayuda", site.paths())

    async def test_leaving_the_scope_is_explained(self):
        site = self.site()
        await self.open(site)
        done = await self.session.call("abrir", url="http://127.0.0.2:8009/")
        self.assertFalse(done["ok"])
        self.assertIn("scope", done["reason"])

    async def test_pay_and_delete_buttons_are_not_clicked(self):
        site = self.site({"/": """<button onclick="fetch('/hecho')">Pagar ahora</button>
            <button onclick="fetch('/hecho')" aria-label="Eliminar cuenta"><svg width=9 height=9></svg></button>
            <button onclick="fetch('/hecho')" title="Delete">X</button>
            <input type=submit value="Buy now" onclick="fetch('/hecho')">
            <button onclick="fetch('/hecho')" id="btn-delete-user">⚙</button>
            <a href="/hecho">Borrar</a>"""})
        await self.open(site)
        seen = await self.look(site.url + "/")
        self.assertEqual(len(seen["elements"]), 6)
        for e in seen["elements"]:
            done = await self.act("pulsar", element=e["n"])
            self.assertFalse(done["ok"], e)
            self.assertIn("nunca", done["reason"])
        self.assertNotIn("/hecho", site.paths())

    async def test_confirmation_dialogs_are_dismissed(self):
        site = self.site({"/": "<button onclick=\"if(confirm('¿Seguro que sigues?'))fetch('/si')\">Seguir</button>"})
        await self.open(site)
        await self.look(site.url + "/")
        done = await self.act("pulsar", "Seguir")
        self.assertIn("¿Seguro que sigues?", done["dialog"])
        self.assertNotIn("/si", site.paths())

    async def test_password_only_in_password_field(self):
        site = self.site({"/": "<input aria-label=Nota><input type=password aria-label=Clave>"})
        await self.open(site)
        await self.look(site.url + "/")
        self.assertFalse((await self.act("escribir", "Nota", text=self.PASSWORD, secret=True))["ok"])
        self.assertTrue((await self.act("escribir", "Clave", text=self.PASSWORD, secret=True))["ok"])
        self.assertNotIn(self.PASSWORD, str(await self.look()))

    async def test_capture_hides_secrets(self):
        site = self.site({"/": f"<body style='background:white'><p>{self.PASSWORD}</p><input id=v>"
                               f"<script>v.value='{self.PASSWORD}'</script>", "/b": "<body style='background:white'>nada"})
        session = await self.open(site)

        async def covered(path):
            await session.call("abrir", url=site.url + path)
            done = await session.call("capturar", secrets=[self.PASSWORD])
            image = Image.open(io.BytesIO((browser.CAPTURES_DIR / session.id / done["file"]).read_bytes())).convert("RGB")
            return sum(n for n, colour in image.getcolors(1 << 24) if colour == (255, 0, 255))
        self.assertEqual(await covered("/b"), 0)
        self.assertGreater(await covered("/"), 3000)

    async def test_accounts_do_not_share_cookies(self):
        site = self.site({"/entrar": (200, {"Set-Cookie": "sid=de-a"}, "ok"),
                          "/yo": lambda r: r.headers.get("Cookie") or "nadie"})
        await self.open(site)
        await self.session.call("cambiar_cuenta", account="A")
        await self.look(site.url + "/entrar")
        self.assertIn("de-a", (await self.look(site.url + "/yo"))["text"])
        await self.session.call("cambiar_cuenta", account="B")
        self.assertIn("nadie", (await self.look(site.url + "/yo"))["text"])
        await self.session.call("cambiar_cuenta", account="A")
        self.assertIn("de-a", (await self.look())["text"])
        self.assertEqual({r["account"] for r in db.query("SELECT account FROM browser_requests")}, {"A", "B"})

    async def test_replay_goes_through_the_proxy(self):
        site = self.site({"/entrar": (200, {"Set-Cookie": "sid=de-a"}, "ok"), "/yo": lambda r: r.headers.get("Cookie") or "nadie",
                          "/salta": (302, {"Location": "http://127.0.0.2:8009/"}, "")})
        await self.open(site)
        await self.session.call("cambiar_cuenta", account="A")
        await self.look(site.url + "/entrar")
        before = db.query_one("SELECT COUNT(*) c FROM browser_requests")["c"]
        for account, body in (("A", "sid=de-a"), ("anon", "nadie")):
            got = await self.session.call("repetir_peticion", url=site.url + "/yo", account=account)
            self.assertEqual((got["status"], got["body"]), (200, body))
        got = await self.session.call("repetir_peticion", url=site.url + "/salta", account="A")
        self.assertEqual((got["status"], got["location"]), (302, "http://127.0.0.2:8009/"))
        self.assertFalse((await self.session.call("repetir_peticion", url="http://127.0.0.2:8009/", account="A"))["ok"])
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM browser_requests")["c"], before + 3)

    async def test_challenges_are_recognised(self):
        pages = {"captcha": "<iframe src='http://127.0.0.2:8009/recaptcha/api2/anchor'></iframe>",
                 "phone": "Introduce tu teléfono y te enviaremos un SMS <input type=tel>",
                 "email_code": "Te hemos enviado un código a tu correo <input autocomplete=one-time-code>",
                 "": "<p>Contacto: teléfono 900 000 000. Escribe a nuestro correo.</p><input aria-label=Buscar>"}
        site = self.site({f"/{k or 'nada'}": v for k, v in pages.items()})
        await self.open(site)
        for kind in pages:
            with self.subTest(kind):
                self.assertEqual((await self.look(f"{site.url}/{kind or 'nada'}"))["challenge"], kind)

    async def test_huge_or_endless_page(self):
        def endless(request):
            request.send_response(200)
            request.send_header("Content-Type", "text/html")
            request.end_headers()
            try:
                for _ in range(600):
                    request.wfile.write(b"<p>sigue</p>")
                    request.wfile.flush()
                    time.sleep(0.05)
            except OSError:
                pass
            raise ConnectionError
        site = self.site({"/": "".join(f"<a href='/{i}'>Enlace {i}</a> <p>texto largo</p>" for i in range(5000)),
                          "/infinita": endless, "/bucle": "<script>setTimeout(()=>{while(1);},300)</script>hola"})
        await self.open(site)
        started = time.monotonic()
        seen = await self.look(site.url + "/")
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(len(seen["elements"]), 80)
        self.assertLessEqual(len(seen["text"]), 6000)
        for path in ("/infinita", "/bucle"):
            with self.subTest(path):
                started = time.monotonic()
                await self.session.call("abrir", url=site.url + path)
                await self.session.call("mirar")
                self.assertLess(time.monotonic() - started, 25)
        self.assertTrue((await self.session.call("abrir", url=site.url + "/otra"))["ok"], "the session must survive")

    @unittest.skipIf(os.name == "nt", "uses ps")
    async def test_closing_the_browser_ends_the_session(self):
        site = self.site()
        session = await self.open(site)
        await self.look(site.url + "/")
        main = [p for p in alive(session.workdir) if "--type=" not in p and "remote-debugging-pipe" in p]
        os.kill(int(main[0].split()[0]), signal.SIGTERM)
        await self.until(session.closed.is_set)
        await self.until(lambda: db.get("browser_sessions", session.id)["finished_at"])
        row = db.get("browser_sessions", session.id)
        self.assertEqual(row["status"], "closed")
        self.assertIn("ventana", row["reason"])


if __name__ == "__main__":
    unittest.main()
