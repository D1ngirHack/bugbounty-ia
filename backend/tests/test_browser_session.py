"""Browser sessions: permissions, scope changes, secrets and clean endings. Local sites only."""
import asyncio
import json
import os
import signal
import sqlite3
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import browser, db  # noqa: E402
from tests.browser_base import BrowserCase, alive  # noqa: E402

SEND = "<script>fetch('%s',{method:'%s',body:'%s',headers:{'Content-Type':'application/x-www-form-urlencoded'}})" \
       ".then(r=>document.title='estado '+r.status,()=>document.title='error')</script>"


def send(path="/nota", method="POST", body="texto=hola"):
    return SEND % (path, method, body)


class PermissionTests(BrowserCase):
    async def test_post_waits_for_permission(self):
        site = self.site({"/": send()})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        permission = (await self.waiting())[0]
        await asyncio.sleep(0.3)
        self.assertEqual(site.paths("POST"), [])
        shown = json.loads(permission["request"])
        self.assertEqual((shown["method"], shown["fields"]), ("POST", [{"name": "texto", "value": "hola"}]))
        browser.answer(permission["id"], "once")
        await self.until(lambda: site.paths("POST"))
        await asyncio.sleep(0.3)
        self.assertEqual(site.paths("POST"), ["/nota"])
        self.assertEqual(len(self.permissions("allowed")), 1)

    async def test_deny_sends_nothing_and_is_not_asked_again(self):
        site = self.site({"/": send()})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        browser.answer((await self.waiting())[0]["id"], "no")
        await session.call("abrir", url=site.url + "/")
        await asyncio.sleep(0.6)
        self.assertEqual((site.paths("POST"), self.permissions()), ([], []))

    async def test_expiry_sends_nothing_and_pauses(self):
        site = self.site({"/": send()})
        with mock.patch.object(browser, "PERMISSION_SECONDS", 0.5):
            session = await self.open(site)
            await session.call("abrir", url=site.url + "/")
            await self.until(lambda: self.permissions("expired"))
        await asyncio.sleep(0.3)
        self.assertEqual(site.paths("POST"), [])
        self.assertEqual(db.get("browser_sessions", session.id)["status"], "paused")

    async def test_session_permission_covers_same_pattern_only(self):
        site = self.site({"/a": send("/pedidos/1/nota"), "/b": send("/pedidos/2/nota"), "/c": send("/pedidos/2/otra")})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/a")
        browser.answer((await self.waiting())[0]["id"], "session")
        await self.until(lambda: site.paths("POST"))
        await session.call("abrir", url=site.url + "/b")
        await self.until(lambda: len(site.paths("POST")) == 2)
        await session.call("abrir", url=site.url + "/c")
        await self.waiting()
        self.assertEqual(site.paths("POST"), ["/pedidos/1/nota", "/pedidos/2/nota"])

    async def test_never_is_not_offered(self):
        site = self.site({"/a": send("/checkout/pay"), "/b": send("/nota", "DELETE"), "/c": send("/account/delete")})
        session = await self.open(site)
        for path in ("/a", "/b", "/c"):
            await session.call("abrir", url=site.url + path)
        await asyncio.sleep(0.5)
        self.assertEqual((self.permissions(), site.paths("POST"), site.paths("DELETE")), ([], [], []))
        self.assertIn("never", [a["status"] for a in db.query("SELECT * FROM browser_actions")])

    async def test_same_pattern_waiting_is_one_permission(self):
        site = self.site({"/": send() * 5})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        await self.until(lambda: self.permissions() and self.permissions()[0]["count"] == 5)
        self.assertEqual(len(self.permissions()), 1)
        browser.answer(self.permissions()[0]["id"], "once")
        await self.until(lambda: len(site.paths("POST")) == 5)

    async def test_once_covers_only_what_was_shown(self):
        site = self.site({"/": send(body="texto=uno") + "<script>setTimeout(()=>fetch('/nota',{method:'POST',body:"
                               "'texto=dos',headers:{'Content-Type':'application/x-www-form-urlencoded'}}),300)</script>"})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        await self.until(lambda: self.permissions() and self.permissions()[0]["count"] == 2)
        browser.answer(self.permissions()[0]["id"], "once")
        second = (await self.waiting())[0]
        self.assertIn("dos", second["request"])
        await self.until(lambda: site.paths("POST"))
        await asyncio.sleep(0.3)
        self.assertEqual([h.body for h in site.hits if h.command == "POST"], ["texto=uno"])

    async def test_answer_twice_or_unknown(self):
        site = self.site({"/": send()})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        pid = (await self.waiting())[0]["id"]
        self.assertTrue(browser.answer(pid, "no"))
        self.assertFalse(browser.answer(pid, "once"))
        self.assertFalse(browser.answer("nada", "once"))

    async def test_manual_mode_does_not_ask_but_keeps_scope(self):
        out = self.site(ip="127.0.0.2")
        site = self.site({"/": send() + f"<img src='{out.url}/x'>"})
        session = await self.open(site)
        await session.set_manual(True)
        await session.call("abrir", url=site.url + "/")
        await self.until(lambda: site.paths("POST"))
        await asyncio.sleep(0.3)
        self.assertEqual((self.permissions(), out.conns), ([], 0))
        await session.set_manual(False)
        await session.call("abrir", url=site.url + "/")
        await self.waiting()


class ScopeTests(BrowserCase):
    async def test_scope_change_applies_to_next_request(self):
        site = self.site()
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/uno")
        db.update("projects", self.proj["id"], {"out_scope": [{"type": "url", "value": site.url}]})
        await session.call("abrir", url=site.url + "/dos")
        self.assertEqual(site.paths(), ["/uno"])

    async def test_external_host_needs_the_person_and_exclusions_win(self):
        cdn, bad = self.site(ip="127.0.0.2"), self.site(ip="127.0.0.2")
        site = self.site({"/": f"<img src='{cdn.url}/a'><img src='{bad.url}/b'>"})
        session = await self.open(site, out_scope=[{"type": "url", "value": bad.url}])
        await session.call("abrir", url=site.url + "/")
        await self.until(lambda: cdn.url[7:] in browser.view(self.scan["id"])["blocked"])
        self.assertEqual(cdn.conns, 0)
        # Written as a URL, in capitals: it is stored as host:port all the same.
        self.assertEqual(await session.allow_external(cdn.url.upper() + "/"), "")
        self.assertNotIn(cdn.url[7:], browser.view(self.scan["id"])["blocked"])
        self.assertIn("exclu", await session.allow_external(bad.url[7:]))
        await session.call("abrir", url=site.url + "/")
        await self.until(lambda: cdn.paths())
        self.assertEqual(bad.conns, 0)


class DataTests(BrowserCase):
    async def test_saved_requests_have_no_secrets(self):
        secret = self.PASSWORD
        site = self.site({
            "/": (200, {"Set-Cookie": "sid=galleta-secreta"},
                  send("/login", body="user=ana&password=" + secret)),
            "/login": (200, {"Content-Type": "application/json"}, json.dumps(
                {"eco": secret, "access_token": "token-de-sesion", "nombre": "Ana"}))})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/?clave=" + secret)
        browser.answer((await self.waiting())[0]["id"], "once")
        await self.until(lambda: db.query("SELECT 1 FROM browser_requests WHERE method = 'POST'"))
        db.execute("DELETE FROM accounts")
        dump = "\n".join(str(v) for t in ("actions", "requests", "permissions", "sessions")
                         for r in db.query(f"SELECT * FROM browser_{t}") for v in r.values())
        for bad in (secret, json.dumps(secret)[1:-1], "galleta-secreta", "token-de-sesion"):
            self.assertNotIn(bad, dump)
        self.assertIn("Ana", dump)

    async def test_delete_scan_and_project_remove_browser_data(self):
        site = self.site()
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        await self.until(lambda: db.query("SELECT 1 FROM browser_requests"))
        folder = browser.CAPTURES_DIR / session.id
        folder.mkdir(parents=True, exist_ok=True)
        await session.close("fin")
        browser.delete_scan_data(self.scan["id"])
        for table in ("actions", "requests", "permissions", "sessions"):
            self.assertEqual(db.query(f"SELECT * FROM browser_{table}"), [], table)
        self.assertFalse(folder.exists())


class LifeTests(BrowserCase):
    async def test_missing_program_data_opens_nothing(self):
        site = self.site()
        self.project(site, platform="secur0")
        with self.assertRaises(browser.MissingData):
            await browser.Session.open(self.scan["id"])
        self.assertEqual(site.conns, 0)

    @unittest.skipIf(os.name == "nt", "uses ps")
    async def test_close_leaves_no_processes(self):
        site = self.site({"/": send()})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        await self.waiting()
        self.assertTrue(alive(session.workdir))
        started = time.monotonic()
        await session.close("Parado")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(alive(session.workdir), [])
        self.assertEqual((site.paths("POST"), self.permissions()), ([], []))
        self.assertFalse(Path(session.workdir).exists())

    @unittest.skipIf(os.name == "nt", "uses ps")
    async def test_kill_worker_leaves_nothing_and_is_reported(self):
        site = self.site({"/": send()})
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        await self.waiting()
        os.kill(session.proc.pid, signal.SIGKILL)
        await self.until(lambda: session.closed.is_set())
        await self.until(lambda: not alive(session.workdir))
        with self.assertRaises(browser.Closed):
            await session.call("abrir", url=site.url + "/")
        self.assertEqual(site.paths("POST"), [])
        # close() marks the session closed first and records the final status after cleaning up.
        await self.until(lambda: db.get("browser_sessions", session.id)["status"] == "error")

    @unittest.skipIf(os.name == "nt", "uses ps")
    async def test_worker_ends_when_the_app_disappears(self):
        site = self.site()
        session = await self.open(site)
        await session.call("abrir", url=site.url + "/")
        session.writer.transport.abort()  # what the worker sees when the app is killed
        await self.until(lambda: not alive(session.workdir))

    async def test_restart_marks_interrupted(self):
        self.project(self.site())
        row = db.insert("browser_sessions", {"scan_id": self.scan["id"], "project_id": "x", "status": "running"})
        db.insert("browser_permissions", {"session_id": row["id"], "status": "waiting"})
        browser.mark_interrupted()
        self.assertEqual(db.get("browser_sessions", row["id"])["status"], "interrupted")
        self.assertEqual(len(self.permissions("expired")), 1)


class MigrationTests(unittest.TestCase):
    def test_old_database_gets_the_tables_after_a_backup(self):
        import tempfile
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            path = Path(tmp, "app.db")
            with mock.patch.object(db, "_conn", sqlite3.connect(str(path), check_same_thread=False)):
                db._conn.row_factory = sqlite3.Row
                db.init_db()
                for table in ("accounts", "browser_sessions"):
                    db.execute(f"DROP TABLE {table}")
                before = len(db.query("SELECT * FROM projects"))
                db.init_db()
                self.assertEqual(db.query("SELECT * FROM accounts"), [])
                self.assertEqual(len(db.query("SELECT * FROM projects")), before)
                self.assertEqual(len(list(Path(tmp).glob("app.db.copia-*"))), 1)
                db.init_db()
                self.assertEqual(len(list(Path(tmp).glob("app.db.copia-*"))), 1)
                db._conn.close()


if __name__ == "__main__":
    unittest.main()
