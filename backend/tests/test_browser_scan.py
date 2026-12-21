"""The browser phase inside a scan: order, stop and the missing-data case."""
import asyncio
import os
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from app import agent, browser, browser_agent, db, llm, runner  # noqa: E402
from app.routers import scans as scans_router  # noqa: E402
from app.main import app  # noqa: E402
from tests.browser_base import BrowserCase, alive  # noqa: E402
from tests.shop import shop  # noqa: E402


class BrowserScanTests(BrowserCase):
    def api(self):
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        self.addCleanup(client.close)
        return client

    async def test_browser_phase_runs_last_and_alone(self):
        order = []
        site = shop()
        self.addCleanup(site.close)
        project = self.project(site)
        db.update("scans", self.scan["id"], {"status": "pending", "phases": ["recon", "browser"]})

        async def fake_steps(scan_id, *a, **k):
            order.append("tools")

        async def fake_browser(scan_id):
            order.append("browser")
            return "ok"
        with mock.patch.object(agent, "_run_pending", fake_steps), \
                mock.patch.object(agent, "build_plan", mock.AsyncMock(return_value=([], "builtin"))), \
                mock.patch.object(agent, "analyze_scan", mock.AsyncMock()), \
                mock.patch.object(agent, "discover_new_hosts", lambda *a: []), \
                mock.patch.object(browser_agent, "run", fake_browser):
            await agent.run_scan(self.scan["id"])
        self.assertEqual(order, ["tools", "browser"])

    async def test_browser_only_scan(self):
        ran = []
        site = shop()
        self.addCleanup(site.close)
        self.project(site)
        db.update("scans", self.scan["id"], {"status": "pending", "phases": ["browser"]})
        with mock.patch.object(browser_agent, "run", mock.AsyncMock(side_effect=lambda s: ran.append(s) or "ok")), \
                mock.patch.object(agent, "build_plan", mock.AsyncMock(return_value=([], "builtin"))):
            await agent.run_scan(self.scan["id"])
        self.assertEqual(ran, [self.scan["id"]])
        self.assertEqual(db.get("scans", self.scan["id"])["status"], "completed")

    @unittest.skipIf(os.name == "nt", "uses ps")
    async def test_stop_closes_the_browser_fast_even_with_a_permission_waiting(self):
        site = shop(hook="<script>fetch('/x',{method:'POST',body:'a'})</script>")
        self.addCleanup(site.close)
        project = self.project(site)
        db.update("scans", self.scan["id"], {"status": "pending", "phases": ["browser"]})

        async def drive(scan_id):
            session = await browser.Session.open(scan_id)
            await session.call("abrir", url=site.url + "/")
            await asyncio.sleep(30)
        with mock.patch.object(browser_agent, "run", drive), \
                mock.patch.object(agent, "build_plan", mock.AsyncMock(return_value=([], "builtin"))):
            runner.launch(self.scan["id"], project["id"], agent.run_scan(self.scan["id"]))
            await self.until(lambda: (s := browser.of_scan(self.scan["id"])) and alive(s.workdir))
            workdir = browser.of_scan(self.scan["id"]).workdir
            started = time.monotonic()
            await scans_router.stop_scan(self.scan["id"])  # same event loop as the scan task
            self.assertLess(time.monotonic() - started, 10)
            await self.until(lambda: not alive(workdir))
            self.assertIsNone(browser.of_scan(self.scan["id"]))

    async def test_not_installed_phase_is_skipped_with_a_reason(self):
        site = shop()
        self.addCleanup(site.close)
        self.project(site)
        db.update("scans", self.scan["id"], {"status": "pending", "phases": ["browser"]})
        with mock.patch.object(browser, "python_path", lambda: Path("/no/existe")), \
                mock.patch.object(agent, "build_plan", mock.AsyncMock(return_value=([], "builtin"))):
            await agent.run_scan(self.scan["id"])
        row = db.row_out(db.query_one("SELECT * FROM browser_sessions WHERE scan_id = ?", (self.scan["id"],)))
        self.assertEqual(row["status"], "skipped")
        self.assertIn("instala", row["reason"].lower())

    async def test_missing_program_data_becomes_a_task(self):
        site = shop()
        self.addCleanup(site.close)
        self.project(site, platform="secur0")
        db.update("scans", self.scan["id"], {"status": "pending", "phases": ["browser"]})
        with mock.patch.object(agent, "build_plan", mock.AsyncMock(return_value=([], "builtin"))):
            await agent.run_scan(self.scan["id"])
        self.assertEqual(site.conns, 0)
        row = db.query_one("SELECT * FROM browser_sessions WHERE scan_id = ?", (self.scan["id"],))
        self.assertEqual(row["status"], "needs_input")
        self.assertIn("falta", row["reason"].lower())


if __name__ == "__main__":
    unittest.main()
