"""Test-account passwords under BUGBOUNTY_KEY_FILE. Synthetic data, temporary keys, in-memory database."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from app import browser, db, llm

SECRET = "Contr4seña-sintética!"


class PrivateAccountsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(db.SCHEMA)
        self.addCleanup(conn.close)
        self.enter(patch.object(db, "_conn", conn))
        self.key = Path(tmp.name, "settings.key")
        self.key.write_bytes(Fernet.generate_key())
        self.key.chmod(0o600)
        self.enter(patch.dict(os.environ, BUGBOUNTY_KEY_FILE=str(self.key)))
        self.project = db.insert("projects", {"name": "Tienda", "platform": "otro"})

    def enter(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def raw(self, name="A"):
        return db.query_one("SELECT password FROM accounts WHERE name = ?", (name,))["password"]

    def api(self):
        from fastapi.testclient import TestClient
        from app.main import app
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        self.addCleanup(client.close)
        return client

    def test_given_and_generated_passwords_are_stored_encrypted(self):
        browser.new_account(self.project, "A", password=SECRET)
        generated = browser.new_account(self.project, "B")
        self.assertTrue(self.raw("A").startswith("fernet:v1:"))
        self.assertNotIn(SECRET, self.raw("A"))
        self.assertTrue(self.raw("B").startswith("fernet:v1:"))
        known = browser.accounts(self.project["id"])
        self.assertEqual(known[0]["password"], SECRET)
        self.assertEqual(len(known[1]["password"]), 20)
        self.assertNotEqual(generated["password"], known[1]["password"])  # what was stored is the sealed form

    def test_marker_fills_the_real_password(self):
        browser.new_account(self.project, "A", password=SECRET)
        text, secret = browser.fill("{{cuenta.A.contraseña}}", browser.accounts(self.project["id"]))
        self.assertEqual((text, secret), (SECRET, True))

    def test_edit_through_api_stores_encrypted_and_never_shows_it(self):
        account = browser.new_account(self.project, "A")
        client = self.api()
        reply = client.put(f"/api/accounts/{account['id']}", json={"name": "A", "password": SECRET})
        self.assertEqual(reply.status_code, 200)
        self.assertNotIn(SECRET, reply.text)
        self.assertNotIn(SECRET, self.raw())
        self.assertEqual(browser.accounts(self.project["id"])[0]["password"], SECRET)
        listing = client.get(f"/api/projects/{self.project['id']}/accounts")
        self.assertEqual(listing.json()[0]["password"], llm.API_KEY_MASK)

    def test_old_plain_passwords_are_encrypted_by_seal_existing(self):
        db.insert("accounts", {"project_id": self.project["id"], "name": "A", "password": SECRET})
        db.insert("accounts", {"project_id": self.project["id"], "name": "B", "password": ""})
        self.assertEqual(db.seal_existing()["database"], 1)
        self.assertTrue(self.raw("A").startswith("fernet:v1:"))
        self.assertEqual(self.raw("B"), "")
        self.assertEqual(db.seal_existing()["database"], 0)
        self.assertEqual(browser.accounts(self.project["id"])[0]["password"], SECRET)

    def test_without_key_variable_nothing_changes(self):
        del os.environ["BUGBOUNTY_KEY_FILE"]
        browser.new_account(self.project, "A", password=SECRET)
        self.assertEqual(self.raw(), SECRET)
        self.assertEqual(db.seal_existing(), {"database": 0, "copies": 0})

    def test_missing_or_changed_key_locks_passwords_but_not_the_listing(self):
        browser.new_account(self.project, "A", password=SECRET)
        stored = self.raw()
        self.key.write_bytes(Fernet.generate_key())
        with self.assertRaises(db.SettingsLocked):
            browser.accounts(self.project["id"])
        self.key.unlink()
        with self.assertRaises(db.SettingsLocked):
            browser.accounts(self.project["id"])
        listing = self.api().get(f"/api/projects/{self.project['id']}/accounts")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()[0]["password"], llm.API_KEY_MASK)
        self.assertEqual(self.raw(), stored)

    def test_locked_key_during_browser_phase_does_not_leave_the_scan_running(self):
        import asyncio
        from unittest.mock import AsyncMock
        from app import agent, browser_agent

        scan = db.insert("scans", {"project_id": self.project["id"], "status": "running", "summary": ""})
        with patch.object(browser, "python_path", return_value=Path(__file__)), \
                patch.object(browser_agent, "run", AsyncMock(side_effect=db.SettingsLocked)):
            asyncio.run(agent._run_browser_phase(scan["id"]))
        self.assertEqual(db.get("scans", scan["id"])["status"], "awaiting_manual")
        session = db.query_one("SELECT status, reason FROM browser_sessions WHERE scan_id = ?", (scan["id"],))
        self.assertEqual(session["status"], "needs_input")
        self.assertIn("BUGBOUNTY_KEY_FILE", session["reason"])


if __name__ == "__main__":
    unittest.main()
