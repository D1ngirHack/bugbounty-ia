"""Stopping, resuming and recovering scans. Fake tools only; nothing leaves this machine."""
import asyncio
import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import agent, db, llm, runner, tools  # noqa: E402

# Starts a child that writes to a file for ever; both can ignore the polite request to finish.
PARENT = """
import signal, subprocess, sys, time
if sys.argv[2] == 'stubborn' and hasattr(signal, 'SIGTERM'):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = '''
import signal, sys, time
if sys.argv[2] == 'stubborn':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
while True:
    open(sys.argv[1], 'a').write('x'); time.sleep(0.05)
'''
subprocess.Popen([sys.executable, '-c', child, sys.argv[1], sys.argv[2]])
print('primera linea', flush=True)
if sys.argv[2] == 'leaves':
    time.sleep(0.5); sys.exit(0)
time.sleep(120)
"""


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.beat = Path(self.tmp.name, "latido")
        self.saved = []

    def argv(self, mode):
        return [sys.executable, "-c", PARENT, str(self.beat), mode]

    def assertChildIsDead(self):
        self.assertTrue(self.beat.exists())
        time.sleep(0.3)
        size = self.beat.stat().st_size
        time.sleep(0.5)
        self.assertEqual(self.beat.stat().st_size, size, "a child process is still running")

    async def _cancel_when_started(self, mode):
        task = asyncio.create_task(runner.run(self.argv(mode), self.tmp.name, 60, self.saved.append))
        for _ in range(200):
            await asyncio.sleep(0.05)
            if self.beat.exists():
                break
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

    def test_stop_closes_children_and_keeps_output(self):
        asyncio.run(self._cancel_when_started("normal"))
        self.assertChildIsDead()
        self.assertIn("primera linea", self.saved[-1])

    def test_stop_forces_tools_that_ignore_it(self):
        with mock.patch.object(runner, "GRACE_SECONDS", 1):
            asyncio.run(self._cancel_when_started("stubborn"))
        self.assertChildIsDead()

    def test_timeout_keeps_partial_output(self):
        result = asyncio.run(runner.run(self.argv("normal"), self.tmp.name, 6, self.saved.append))
        self.assertTrue(result["timed_out"])
        self.assertIn("primera linea", result["output"])
        self.assertChildIsDead()

    @unittest.skipIf(os.name == "nt", "Windows cannot find the children of a finished process")
    def test_leftover_children_are_closed_after_a_normal_end(self):
        result = asyncio.run(runner.run(self.argv("leaves"), self.tmp.name, 20, self.saved.append))
        self.assertFalse(result["timed_out"])
        self.assertIn("primera linea", result["output"])
        self.assertChildIsDead()

    def test_output_is_saved_while_running(self):
        code = "import time\nfor i in range(8): print(i, flush=True); time.sleep(0.1)"
        with mock.patch.object(runner, "SAVE_EVERY", 0.1):
            result = asyncio.run(runner.run([sys.executable, "-c", code], self.tmp.name, 20, self.saved.append))
        self.assertGreater(len(self.saved), 2)
        self.assertEqual(result["exit_code"], 0)


@unittest.skipIf(os.name == "nt", "uses a fake tool written as a POSIX script")
class ScanFlowTests(unittest.TestCase):
    PROJECT = {"name": "Demo", "platform": "secur0", "rules": "",
               "in_scope": [{"type": "domain", "value": "app.example.com"}], "out_scope": []}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        old = db._conn, db.PROJECTS_ROOT
        db._conn = sqlite3.connect(":memory:", check_same_thread=False)
        db._conn.row_factory = sqlite3.Row
        db.PROJECTS_ROOT = Path(self.tmp.name)

        def restore():
            db._conn.close()
            db._conn, db.PROJECTS_ROOT = old
        self.addCleanup(restore)
        db.init_db()
        self.log = Path(self.tmp.name, "log")
        self.tool = Path(self.tmp.name, "herramienta")
        self.set_tool("echo https://app.example.com ok")
        for target, attr, value in (
                (tools, "resolve_binary", lambda *a, **k: ("httpx", str(self.tool))),
                (llm, "is_configured", lambda *a, **k: False),
                (runner, "GRACE_SECONDS", 1)):
            patcher = mock.patch.object(target, attr, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def set_tool(self, body):
        self.tool.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {self.log}\n{body}\n')
        self.tool.chmod(0o755)

    def set_handle(self, name="ana"):
        llm.save_settings({"platform_rules": {"secur0": {
            "username": name, "user_agent": "Secur0-[username]-[user-agent]",
            "headers": "X-Secur0-Username: [username]"}}})

    def scan(self, *commands, project=None):
        proj = db.insert("projects", {**self.PROJECT, **(project or {})})
        scan = db.insert("scans", {"project_id": proj["id"], "phases": ["discovery"], "status": "pending"})
        agent._add_steps(scan["id"], [{"tool": "httpx", "title": c, "command": c} for c in commands])
        return proj, scan

    def steps(self, scan):
        return db.query("SELECT * FROM steps WHERE scan_id = ? ORDER BY idx", (scan["id"],))

    def client(self):
        from fastapi.testclient import TestClient
        from app.main import app
        return TestClient(app, base_url="http://127.0.0.1:8000")

    def wait(self, client, sid, status, seconds=10):
        for _ in range(seconds * 20):
            data = client.get(f"/api/scans/{sid}").json()
            if data["status"] in status:
                return data
            time.sleep(0.05)
        self.fail(f"scan stayed in {data['status']}")

    def test_headers_are_sent_and_command_is_recorded(self):
        self.set_handle()
        _, scan = self.scan("httpx -u https://app.example.com")
        asyncio.run(agent.run_scan(scan["id"], resume=True))
        self.assertIn("X-Secur0-Username: ana", self.log.read_text())
        self.assertIn("User-Agent: Secur0-ana-BugBountyAI", self.log.read_text())
        step = self.steps(scan)[0]
        self.assertEqual(step["status"], "done")
        self.assertIn("X-Secur0-Username: ana", step["command"])

    def test_missing_data_is_asked_then_saved_and_the_step_runs(self):
        with self.client() as client:
            proj, scan = self.scan("httpx -u https://app.example.com")
            asyncio.run(agent.run_scan(scan["id"], resume=True))
            self.assertFalse(self.log.exists(), "nothing may be sent without the required headers")
            detail = client.get(f"/api/scans/{scan['id']}").json()
            self.assertEqual(detail["steps"][0]["status"], "needs_input")
            self.assertEqual(detail["steps"][0]["needs"][0]["key"], "username")
            self.assertEqual(client.get(f"/api/projects/{proj['id']}").json()["tasks_count"], 1)
            url = f"/api/scans/{scan['id']}/identity"
            self.assertEqual(client.post(url, json={}).status_code, 400)
            self.assertEqual(client.post(url, json={"username": "a\nX-Evil: 1"}).status_code, 400)
            self.assertEqual(client.post(url, json={"username": "ana"}).status_code, 200)
            detail = self.wait(client, scan["id"], ["completed"])
            self.assertEqual(detail["steps"][0]["status"], "done")
            self.assertIn("X-Secur0-Username: ana", self.log.read_text())
            self.assertEqual(client.get("/api/settings").json()["platform_rules"]["secur0"]["username"], "ana")

    def test_stop_cancels_everything_and_skips_analysis(self):
        self.set_handle()
        self.set_tool("echo parcial; sleep 60")
        with self.client() as client, mock.patch.object(agent, "analyze_scan") as analyze:
            proj = client.post("/api/projects", json=self.PROJECT).json()
            plan = [{"tool": "httpx", "title": str(i), "command": f"httpx -u https://app.example.com/{i}"}
                    for i in range(3)]
            with mock.patch.object(tools, "builtin_plan", return_value=plan):
                scan = client.post(f"/api/projects/{proj['id']}/scans", json={"phases": ["discovery"]}).json()
                for _ in range(100):
                    if self.log.exists():
                        break
                    time.sleep(0.05)
            again = client.post(f"/api/projects/{proj['id']}/scans", json={"phases": ["discovery"]})
            self.assertEqual(again.status_code, 409)
            stopped = client.post(f"/api/scans/{scan['id']}/stop").json()
            self.assertEqual(stopped["status"], "cancelled")
            self.assertEqual([s["status"] for s in stopped["steps"]], ["cancelled"] * 3)
            self.assertIn("parcial", stopped["steps"][0]["output"])
            self.assertEqual(client.post(f"/api/scans/{scan['id']}/stop").status_code, 409)
            analyze.assert_not_called()
            self.assertEqual(len(self.log.read_text().splitlines()), 1)

    def test_deleting_an_active_scan_stops_it(self):
        self.set_handle()
        self.set_tool("sleep 60")
        with self.client() as client:
            proj = client.post("/api/projects", json=self.PROJECT).json()
            scan = client.post(f"/api/projects/{proj['id']}/scans", json={"phases": ["discovery"]}).json()
            self.assertEqual(client.delete(f"/api/scans/{scan['id']}").status_code, 200)
            self.assertIsNone(runner.active_scan(proj["id"]))
            self.assertEqual(db.query("SELECT * FROM steps"), [])

    def test_scope_changes_apply_to_the_next_step(self):
        self.set_handle()
        proj, scan = self.scan("httpx -u https://app.example.com")
        db.update("projects", proj["id"], {"out_scope": [{"type": "domain", "value": "app.example.com"}]})
        asyncio.run(agent.run_scan(scan["id"], resume=True))
        self.assertEqual(self.steps(scan)[0]["status"], "blocked")
        self.assertFalse(self.log.exists())

    def test_rejected_safety_option_becomes_manual(self):
        self.set_handle()
        self.set_tool("echo 'flag provided but not defined: -rl'; exit 2")
        _, scan = self.scan("httpx -u https://app.example.com")
        asyncio.run(agent.run_scan(scan["id"], resume=True))
        step = self.steps(scan)[0]
        self.assertEqual(step["status"], "manual")
        self.assertIn("X-Secur0-Username: ana", step["guide"])

    def test_unfinished_scans_are_marked_on_startup(self):
        _, scan = self.scan("httpx -u https://app.example.com")
        db.update("scans", scan["id"], {"status": "running"})
        agent.mark_interrupted()
        self.assertEqual(db.get("scans", scan["id"])["status"], "interrupted")
        self.assertEqual(self.steps(scan)[0]["status"], "interrupted")

    def test_reanalysis_neither_duplicates_nor_overwrites(self):
        proj, scan = self.scan()
        project = db.row_out(proj)
        found = {"title": "Panel expuesto", "asset": "https://app.example.com/admin", "vuln_type": "panel"}
        other = {"title": "Falta la cabecera HSTS", "asset": "https://app.example.com/admin", "vuln_type": "hsts"}
        agent._save_findings(project, scan["id"], [found, other], "")
        row = db.query_one("SELECT id FROM findings WHERE title = 'Panel expuesto'")
        db.update("findings", row["id"], {"description": "editado a mano"})
        agent._save_findings(project, scan["id"], [
            {**found, "asset": "https://app.example.com/admin/", "description": "nuevo"},
            {**found, "title": "Panel expuesto."}, other], "")
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM findings")["c"], 2)
        self.assertEqual(db.get("findings", row["id"])["description"], "editado a mano")

    def test_rate_limit_is_kept_when_not_sent(self):
        with self.client() as client:
            proj = client.post("/api/projects", json={**self.PROJECT, "rate_limit": 3}).json()
            again = client.put(f"/api/projects/{proj['id']}", json=self.PROJECT).json()
            self.assertEqual(again["rate_limit"], 3)
            bad = client.put(f"/api/projects/{proj['id']}", json={**self.PROJECT, "rate_limit": 0})
            self.assertEqual(bad.status_code, 422)


class MigrationTests(unittest.TestCase):
    def test_old_database_is_backed_up_and_migrated(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            path = Path(tmp, "app.db")
            old = db._conn
            db._conn = sqlite3.connect(str(path), check_same_thread=False)
            db._conn.row_factory = sqlite3.Row
            try:
                db._conn.executescript("CREATE TABLE projects (id TEXT PRIMARY KEY, name TEXT, created_at TEXT);"
                                       "INSERT INTO projects VALUES ('a', 'Viejo', '2025');")
                db.init_db()
                self.assertEqual(db.get("projects", "a")["rate_limit"], 10)
                db.init_db()  # nothing left to migrate: no second copy
                copies = list(Path(tmp).glob("app.db.copia-*"))
                self.assertEqual(len(copies), 1)
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(copies[0].stat().st_mode), 0o600)
                copy = sqlite3.connect(str(copies[0]))
                self.assertEqual(copy.execute("SELECT name FROM projects").fetchone()[0], "Viejo")
                copy.close()
            finally:
                db._conn.close()
                db._conn = old


if __name__ == "__main__":
    unittest.main()
