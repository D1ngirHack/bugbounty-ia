"""What the browser can do. A closed list: no JavaScript and no selectors from outside."""
from playwright.async_api import Error as PlaywrightError

from . import chromium

LOAD_MS = 12000


class Browser:
    def __init__(self, port: int, token: str, captures: str):
        self.port, self.token, self.captures = port, token, captures
        self._browser, self._contexts = None, {}
        self.account = "anon"

    async def open(self, pw, spki: str, visible: bool):
        self._browser = await chromium.launch(pw, self.port, spki, visible)

    async def page(self):
        """The current page of the current account; each account has its own clean session."""
        if self.account not in self._contexts:
            self._contexts[self.account] = await chromium.new_context(
                self._browser, self.port, self.account, self.token)
        pages = self._contexts[self.account].pages
        return pages[-1] if pages else await self._contexts[self.account].new_page()

    async def close(self):
        if self._browser:
            await self._browser.close()

    async def act(self, name: str, args: dict) -> dict:
        handler = {"abrir": self._abrir}.get(name)
        if handler is None:
            return {"ok": False, "reason": f"Acción desconocida: {name}"}
        try:
            return {"ok": True, "reason": "", **(await handler(**args) or {})}
        except PlaywrightError as e:
            return {"ok": False, "reason": str(e).splitlines()[0][:300]}

    async def _abrir(self, url: str):
        page = await self.page()
        await page.goto(url, wait_until="domcontentloaded", timeout=LOAD_MS)
        return {"url": page.url}
