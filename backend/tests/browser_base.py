"""Shared setup for tests that open a real browser session against local sites."""
import asyncio
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import browser, db, llm  # noqa: E402
from tests.webs import Site  # noqa: E402

PYTHON = os.environ.get("NAVEGADOR_PYTHON") or str(browser.python_path())
# A bare name such as "python" (as in CI) is looked up on PATH: the app checks that the file exists.
PYTHON = shutil.which(PYTHON) or PYTHON if not Path(PYTHON).is_absolute() else PYTHON
REQUIRED = os.environ.get("NAVEGADOR_OBLIGATORIO") == "1"
READY = REQUIRED or Path(PYTHON).exists()


def alive(marker: str) -> list:
    """Processes whose command line contains `marker` (Linux only)."""
    out = subprocess.run(["ps", "-eo", "pid,stat,args"], capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if marker in line and " Z" not in line[:14]]


async def close_test_session(session):
    # A previous close may already be running when unittest starts cleanup.
    await session.close("Fin de la prueba")
    while session.tasks:
        await asyncio.wait_for(asyncio.gather(*session.tasks), timeout=15)


@unittest.skipUnless(READY, "el entorno del navegador no está instalado")
class BrowserCase(unittest.IsolatedAsyncioTestCase):
    PASSWORD = "Contr4seña-de-A!"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db_file = Path(self.tmp.name, "app.db")
        old = db._conn
        db._conn = sqlite3.connect(str(self.db_file), check_same_thread=False)
        db._conn.row_factory = sqlite3.Row

        def restore():
            db._conn.close()
            db._conn = old
        self.addCleanup(restore)
        for target, attr, value in (
                (db, "PROJECTS_ROOT", Path(self.tmp.name, "Proyectos")),
                (browser, "CAPTURES_DIR", Path(self.tmp.name, "navegador")),
                (browser, "python_path", lambda: Path(PYTHON)),
                (browser, "can_show_window", lambda: False),
                (llm, "is_configured", lambda *a, **k: False)):
            patcher = mock.patch.object(target, attr, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        db.init_db()
        db.execute("DELETE FROM projects")

    def site(self, routes=None, **kw):
        site = Site(routes, **kw)
        self.addCleanup(site.close)
        return site

    def project(self, *sites, **data):
        project = db.insert("projects", {"name": "Prueba", "platform": "otro", "rate_limit": 500, "out_scope": [],
                                         "in_scope": [{"type": "url", "value": s.url} for s in sites], **data})
        db.insert("accounts", {"project_id": project["id"], "name": "A", "email": "a@pruebas.test",
                               "username": "ana", "password": self.PASSWORD})
        db.insert("accounts", {"project_id": project["id"], "name": "B", "email": "b@pruebas.test",
                               "username": "berto", "password": "Contr4seña-de-B!"})
        self.scan = db.insert("scans", {"project_id": project["id"], "phases": ["browser"], "status": "running"})
        return project

    async def open(self, *sites, **data):
        self.proj = self.project(*sites, **data)
        self.session = await browser.Session.open(self.scan["id"])
        self.addAsyncCleanup(close_test_session, self.session)
        return self.session

    async def until(self, check, seconds=10):
        for _ in range(int(seconds * 20)):
            got = check()
            if got:
                return got
            await asyncio.sleep(0.05)
        self.fail("it did not happen in time")

    def permissions(self, status="waiting"):
        return db.query("SELECT * FROM browser_permissions WHERE status = ? ORDER BY rowid", (status,))

    async def waiting(self, count=1):
        return await self.until(lambda: (p := self.permissions()) and len(p) >= count and p)
