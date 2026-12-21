"""What the browser can do. A closed list: no JavaScript and no selectors from outside."""
import asyncio
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeout

from app import browser_rules, scope

from . import chromium
from .proxy import BLOCKED_HEADER

LOAD_MS = 10000
ACT_MS = 5000
READ_SECONDS = 6
MAX_ELEMENTS, MAX_TEXT, MAX_BODY = 80, 6000, 20000
MASK = "#FF00FF"
NEVER = "La app nunca paga ni borra. Si hace falta, hazlo tú."

# Visible things a person could use, in reading order, also inside open shadow roots.
FIND = """max => {
  const out = [], pick = 'a[href],button,input,select,textarea,summary,[role=button],[role=link],[role=menuitem],[role=tab],[onclick]'
  const shown = e => { const r = e.getBoundingClientRect(), s = getComputedStyle(e)
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' }
  const walk = root => { for (const e of root.querySelectorAll('*')) {
    if (out.length >= max) return
    if (e.matches(pick) && e.type !== 'hidden' && !e.disabled && shown(e)) out.push(e)
    if (e.shadowRoot) walk(e.shadowRoot) } }
  walk(document); return out }"""
DESCRIBE = """list => list.map(e => {
  const tag = e.tagName, type = (e.getAttribute('type') || '').toLowerCase()
  const kind = tag === 'A' || e.getAttribute('role') === 'link' ? 'enlace' : tag === 'SELECT' ? 'lista'
    : tag === 'INPUT' && ['checkbox', 'radio'].includes(type) ? 'casilla' : tag === 'INPUT' && type === 'file' ? 'fichero'
    : tag === 'INPUT' && type === 'password' ? 'contraseña'
    : tag === 'TEXTAREA' || (tag === 'INPUT' && !['submit', 'button', 'image', 'reset'].includes(type)) ? 'campo' : 'botón'
  const button = kind === 'botón'
  const own = [e.getAttribute('aria-label'), !['lista', 'campo', 'contraseña'].includes(kind) && e.innerText,
    button && tag === 'INPUT' && e.value, e.labels && e.labels[0] && e.labels[0].innerText, e.placeholder, e.title,
    e.querySelector && e.querySelector('img[alt]') && e.querySelector('img[alt]').alt, e.name, e.id]
  const label = String(own.find(t => t && String(t).trim()) || '').trim().replace(/\\s+/g, ' ').slice(0, 100)
  const all = [e.getAttribute('aria-label'), kind !== 'lista' && e.innerText, button && e.value, e.title, e.name, e.id]
  return {kind, label, href: tag === 'A' ? e.href : '', names: all.filter(Boolean).map(t => String(t).slice(0, 200)),
    options: tag === 'SELECT' ? [...e.options].slice(0, 15).map(o => o.label) : []} })"""
TEXT = "max => ((document.body && document.body.innerText) || '').replace(/\\n{3,}/g, '\\n\\n').slice(0, max)"
CHALLENGE = """() => {
  const text = ((document.body && document.body.innerText) || '').slice(0, 20000).toLowerCase()
  const has = q => !!document.querySelector(q)
  if (has('iframe[src*=captcha i],iframe[src*="challenges.cloudflare.com"],.g-recaptcha,.h-captcha,.cf-turnstile,input[name*=captcha i],img[src*=captcha i]')) return 'captcha'
  const code = has('input[autocomplete=one-time-code],input[name*=otp i],input[name*=code i],input[name*=codigo i]')
  const phone = /sms|tel[eé]fono|phone|m[oó]vil/.test(text), mail = /correo|e-?mail/.test(text)
  if (has('input[type=tel]') && /sms/.test(text)) return 'phone'
  if (code && phone && !mail) return 'phone'
  if (code && mail) return 'email_code'
  if (/(check your (e-?mail|inbox)|verify your e-?mail|(revisa|comprueba|confirma|verifica) (tu|el) (correo|e-?mail))/.test(text)) return 'email_code'
  return '' }"""
MARK = """secrets => { let n = 0
  const walk = root => { for (const e of root.querySelectorAll('*')) {
    if (e.shadowRoot) walk(e.shadowRoot)
    const own = [...e.childNodes].filter(c => c.nodeType === 3).map(c => c.data).join('') + (e.value || '')
    if (secrets.some(s => own.includes(s))) { e.setAttribute('data-bb-ocultar', ''); n++ } } }
  walk(document); return n }"""


class Rejected(Exception):
    pass


class Browser:
    """One Chromium with a separate session per account. `anon` is a visitor without account."""

    def __init__(self, port: int, config: dict, captures: str, on_closed=lambda: None):
        self.port, self.config, self.captures, self.on_closed = port, config, captures, on_closed
        self._browser, self._contexts = None, {}
        self._elements, self._dialog, self._shots, self._closing = [], "", 0, False
        self.account = "anon"

    async def open(self, pw, spki: str, visible: bool):
        self._browser = await chromium.launch(pw, self.port, spki, visible)
        self._browser.on("disconnected", lambda _b: self._maybe_closed(gone=True))

    async def close(self):
        self._closing = True
        if self._browser:
            await self._browser.close()

    # ------------------------------------------------------------- windows and accounts
    def _maybe_closed(self, gone=False):
        if not self._closing and (gone or not any(c.pages for c in self._contexts.values())):
            self._closing = True
            self.on_closed()

    async def _context(self, account: str):
        if account not in self._contexts:
            context = await chromium.new_context(self._browser, self.port, account, self.config["token"])
            context.on("page", self._watch)
            self._contexts[account] = context
        return self._contexts[account]

    def _watch(self, page):
        async def dialog(d):
            self._dialog = d.message[:300]
            await (d.accept() if d.type == "beforeunload" else d.dismiss())
        page.on("dialog", dialog)
        page.on("close", lambda _p: self._maybe_closed())

    async def page(self):
        context = await self._context(self.account)
        return context.pages[-1] if context.pages else await context.new_page()

    async def _replace(self, page):
        """A page that does not answer: open a clean one and leave the other behind."""
        await page.context.new_page()
        self._elements = []
        try:
            await asyncio.wait_for(page.close(), 3)
        except (asyncio.TimeoutError, PlaywrightError):
            pass

    # ------------------------------------------------------------- entry point
    async def act(self, name: str, args: dict) -> dict:
        handler = {"mirar": self._look, "abrir": self._open, "pulsar": self._click, "escribir": self._type,
                   "elegir": self._choose, "atras": self._back, "esperar": self._wait, "capturar": self._capture,
                   "cambiar_cuenta": self._switch, "repetir_peticion": self._replay}.get(name)
        if handler is None:
            return {"ok": False, "reason": f"No existe la acción «{name}»."}
        self._dialog = ""
        try:
            done = {"ok": True, "reason": "", **(await handler(**args) or {})}
        except Rejected as e:
            done = {"ok": False, "reason": str(e)}
        except TypeError:
            done = {"ok": False, "reason": f"Faltan datos para «{name}» o sobran."}
        except PlaywrightError as e:
            done = {"ok": False, "reason": "No se pudo: " + str(e).splitlines()[0][:200]}
        return {**done, "dialog": self._dialog} if self._dialog else done

    # ------------------------------------------------------------- reading
    async def _look(self):
        page = await self.page()
        try:
            return await asyncio.wait_for(self._read(page), READ_SECONDS)
        except asyncio.TimeoutError:
            await self._replace(page)
            raise Rejected("La página no responde: se ha cerrado.") from None

    async def _read(self, page):
        self._elements, described, text, challenge = [], [], [], ""
        for frame in page.frames:
            room = MAX_ELEMENTS - len(self._elements)
            try:
                found = await frame.evaluate_handle(FIND, max(0, room))
                info = await found.evaluate(DESCRIBE)
                handles = [(await found.get_property(str(i))).as_element() for i in range(len(info))]
                text.append(await frame.evaluate(TEXT, MAX_TEXT))
                challenge = challenge or await frame.evaluate(CHALLENGE)
            except PlaywrightError:
                continue  # the frame has just gone
            for handle, e in zip(handles, info):
                self._elements.append((handle, e, frame))
                described.append({"n": len(self._elements), **{k: v for k, v in e.items() if k != "names"}})
        return {"title": (await page.title())[:200], "url": page.url, "text": "\n".join(filter(None, text))[:MAX_TEXT],
                "elements": described, "challenge": challenge, "account": self.account}

    def _element(self, number):
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= len(self._elements):
            raise Rejected("Ese elemento no está en la página. Vuelve a mirarla.")
        return self._elements[number - 1]

    # ------------------------------------------------------------- moving
    async def _open(self, url: str):
        page = await self.page()
        url = urljoin(page.url if page.url.startswith("http") else "", str(url).strip())
        if urlsplit(url).scheme not in ("http", "https"):
            raise Rejected("Solo se pueden abrir direcciones http o https.")
        return self._arrived(await self._navigate(page.goto(url, wait_until="commit", timeout=LOAD_MS)), page)

    async def _navigate(self, going):
        self._elements = []
        page = await self.page()
        try:
            response = await going
        except PlaywrightTimeout:
            raise Rejected("La página tarda demasiado en responder.") from None
        await self._settle(page)
        return response

    async def _settle(self, page):
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=LOAD_MS / 2)
            await page.wait_for_load_state("networkidle", timeout=1500)
        except PlaywrightError:
            pass  # endless or busy page: work with what there is

    def _arrived(self, response, page):
        if response is not None and (reason := response.headers.get(BLOCKED_HEADER)):
            raise Rejected("Bloqueado: " + bytes.fromhex(reason).decode(errors="replace"))
        return {"url": page.url, "status": response.status if response else None}

    async def _back(self):
        page = await self.page()
        return self._arrived(await self._navigate(page.go_back(wait_until="commit", timeout=LOAD_MS)), page)

    async def _wait(self, seconds: float = 2):
        await asyncio.sleep(max(0, min(10, float(seconds))))

    async def _switch(self, account: str):
        self.account, self._elements = account, []
        return {"url": (await self.page()).url}

    # ------------------------------------------------------------- acting
    async def _click(self, element: int):
        handle, info, _frame = self._element(element)
        if any(browser_rules.never_label(name) for name in info["names"]):
            raise Rejected(NEVER)
        if info["kind"] == "fichero":
            raise Rejected("La app no sube ficheros.")
        await handle.click(timeout=ACT_MS, no_wait_after=True)
        await asyncio.sleep(0.4)
        page = await self.page()
        await self._settle(page)
        return {"url": page.url}

    async def _type(self, element: int, text: str, secret: bool = False):
        handle, info, frame = self._element(element)
        if info["kind"] not in ("campo", "contraseña"):
            raise Rejected("En ese elemento no se puede escribir.")
        if secret:
            if info["kind"] != "contraseña":
                raise Rejected("Una contraseña solo se escribe en un campo de contraseña.")
            if not scope.check_target(frame.url, self.config["in_scope"], self.config["out_scope"])["allowed"]:
                raise Rejected("Una contraseña solo se escribe en una web del scope.")
        enter = text.endswith("\n")
        await handle.fill(text.rstrip("\n"), timeout=ACT_MS)
        if enter:
            await handle.press("Enter", timeout=ACT_MS, no_wait_after=True)
            await asyncio.sleep(0.4)
            await self._settle(await self.page())

    async def _choose(self, element: int, text: str = ""):
        handle, info, _frame = self._element(element)
        if info["kind"] == "casilla":
            return await handle.check(timeout=ACT_MS)
        if info["kind"] != "lista":
            raise Rejected("Ese elemento no es una lista ni una casilla.")
        if text not in info["options"]:
            raise Rejected("Esa opción no está en la lista.")
        await handle.select_option(label=text, timeout=ACT_MS)

    # ------------------------------------------------------------- evidence
    async def _capture(self, secrets: list = ()):
        page = await self.page()
        known = [s for s in secrets if s]
        for frame in page.frames:
            try:
                await asyncio.wait_for(frame.evaluate(MARK, known), READ_SECONDS)
            except PlaywrightError:
                continue
            except asyncio.TimeoutError:
                await self._replace(page)
                raise Rejected("La página no responde: se ha cerrado.") from None
        self._shots += 1
        name = f"{self._shots:03d}.png"
        masks = [f.locator("[data-bb-ocultar], input[type=password]") for f in page.frames]
        await page.screenshot(path=str(Path(self.captures, name)), timeout=ACT_MS, mask=masks, mask_color=MASK)
        return {"file": name, "url": page.url}

    async def _replay(self, url: str, account: str):
        """Repeat a GET as another account. It goes out through the proxy like everything else."""
        context = await self._context(account)
        # The proxy checks the certificate of the web; here only its own is seen.
        response = await context.request.get(url, max_redirects=0, timeout=LOAD_MS, ignore_https_errors=True)
        try:
            self._arrived(response, await self.page())
            return {"status": response.status, "location": response.headers.get("location", ""),
                    "content_type": response.headers.get("content-type", ""),
                    "body": (await response.body()).decode(errors="replace")[:MAX_BODY]}
        finally:
            await response.dispose()
