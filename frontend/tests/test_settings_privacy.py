"""Render the production frontend in Chromium with an isolated, synthetic API."""
import os
import shutil
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

DIST = Path(os.environ.get("UI_TEST_DIST", Path(__file__).resolve().parents[1] / "dist")).resolve()
MASK = "••••••••"
URL = "http://127.0.0.1:5173/#/settings"


class SettingsPrivacyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (DIST / "index.html").is_file():
            raise RuntimeError("Run npm run build in frontend before testing")
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        executable = None if Path(pw.chromium.executable_path).exists() else shutil.which("chromium")
        cls.browser = pw.chromium.launch(executable_path=executable)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.errors, self.saved = [], []
        self.locked = False
        self.page = self.browser.new_page(viewport={"width": 1366, "height": 900}, service_workers="block")
        self.addCleanup(self.page.close)
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda msg: self.errors.append(msg.text) if msg.type == "error" else None)
        self.page.context.route("**/*", self.respond)

    def respond(self, route):
        url = urlsplit(route.request.url)
        path = url.path
        if url.netloc != "127.0.0.1:5173":
            self.errors.append("Unexpected external request")
            return route.abort()
        if path == "/api/settings":
            if self.locked:
                return route.fulfill(status=503, json={
                    "detail": "Ajustes bloqueados. Revisa BUGBOUNTY_KEY_FILE, la clave original y sus permisos."
                })
            if route.request.method == "PUT":
                self.saved.append(route.request.post_data_json["openai"]["api_key"])
            return route.fulfill(json={"provider": "openai", "author": "", "auto_execute": False,
                                       "command_timeout": 300, "openai": {"api_key": MASK, "model": "demo",
                                                                         "base_url": ""}})
        if path == "/api/tools":
            return route.fulfill(json=[])
        if path == "/api/browser/status":
            return route.fulfill(json={"installed": False})
        if path == "/api/sandbox/status":
            return route.fulfill(json={
                "available": True, "modes": ["auto", "bwrap", "docker"], "image": "bugbounty-ai-tools",
                "docker": {"installed": False, "daemon": False, "image_present": False, "available": False,
                           "image": "bugbounty-ai-tools", "detail": "Docker no está instalado."},
                "bwrap": {"installed": True, "path": "/usr/bin/bwrap"},
            })
        if path == "/api/mcp/servers":
            return route.fulfill(json=[])
        if path == "/api/settings/notifications":
            return route.fulfill(json={"webhook_url": "", "configured": False})
        asset = (DIST / ("index.html" if path == "/" else path.lstrip("/"))).resolve()
        if asset.is_relative_to(DIST) and asset.is_file():
            return route.fulfill(path=asset)
        self.errors.append(path)
        route.abort()

    def open_settings(self):
        self.page.goto(URL)
        expect(self.page).to_have_title("BugBounty AI — Recon & Reporting")
        expect(self.page).to_have_url(URL)
        expect(self.page.get_by_role("heading", name="Ajustes", exact=True)).to_be_visible()
        expect(self.page.locator("vite-error-overlay")).to_have_count(0)

    def test_key_is_masked_again_after_save(self):
        self.open_settings()
        field = self.page.get_by_label("API Key", exact=True)
        expect(field).to_have_attribute("type", "password")
        expect(field).to_have_value(MASK)
        field.fill("synthetic-value")
        self.page.get_by_role("button", name="Guardar ajustes").click()
        expect(field).to_have_value(MASK)
        self.assertEqual(self.saved, ["synthetic-value"])
        self.assertEqual(self.errors, [])

    def test_locked_settings_prevent_editing_and_allow_retry(self):
        self.locked = True
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.open_settings()
        expect(self.page.get_by_role("alert")).to_contain_text("Ajustes bloqueados")
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)
        expect(self.page.get_by_label("API Key", exact=True)).to_have_count(0)
        self.locked = False
        self.page.get_by_role("button", name="Volver a intentar").click()
        expect(self.page.get_by_label("API Key", exact=True)).to_have_value(MASK)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)
        self.assertEqual(self.saved, [])
        self.assertEqual([msg for msg in self.errors if "503" not in msg], [])


if __name__ == "__main__":
    unittest.main()
