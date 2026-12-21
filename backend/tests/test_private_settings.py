"""Only synthetic settings, temporary keys and an in-memory database."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from app import db, llm


class PrivateSettingsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(db.SCHEMA)
        self.addCleanup(conn.close)
        self.enter_patch(patch.object(db, "_conn", conn))
        self.key = Path(tmp.name, "settings.key")
        self.key.write_bytes(Fernet.generate_key())
        self.key.chmod(0o600)
        self.enter_patch(patch.dict(os.environ, BUGBOUNTY_KEY_FILE=str(self.key)))

    def enter_patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def raw(self):
        return db.query_one("SELECT value FROM kv WHERE key = 'settings'")["value"]

    def test_mask_and_round_trip(self):
        llm.save_settings({"openai": {"api_key": "synthetic-only"}})
        self.assertNotIn("synthetic-only", self.raw())
        shown = llm.public_settings()
        self.assertEqual(shown["openai"]["api_key"], llm.API_KEY_MASK)
        llm.save_settings(shown)
        self.assertEqual(llm.get_settings()["openai"]["api_key"], "synthetic-only")
        llm.save_settings({"openai": {"api_key": ""}})
        self.assertEqual(llm.get_settings()["openai"]["api_key"], "")

    def test_legacy_settings_encrypted_on_next_save(self):
        path = os.environ.pop("BUGBOUNTY_KEY_FILE")
        llm.save_settings({"author": "sample-user"})
        os.environ["BUGBOUNTY_KEY_FILE"] = path
        self.assertIn("sample-user", self.raw())
        llm.save_settings({})
        self.assertNotIn("sample-user", self.raw())
        self.assertEqual(llm.get_settings()["author"], "sample-user")

    def test_missing_or_changed_key_never_overwrites_settings(self):
        llm.save_settings({"author": "original"})
        original = self.raw()
        self.key.write_bytes(Fernet.generate_key())
        for path in (str(self.key), str(self.key.with_suffix(".missing")), None):
            if path is None:
                del os.environ["BUGBOUNTY_KEY_FILE"]
            else:
                os.environ["BUGBOUNTY_KEY_FILE"] = path
            with self.subTest(path=path), self.assertRaises(db.SettingsLocked):
                llm.save_settings({"author": "replacement"})
            self.assertEqual(self.raw(), original)

    def test_api_reports_locked_settings_without_disclosing_values(self):
        from fastapi.testclient import TestClient
        from app.main import app

        llm.save_settings({"openai": {"api_key": "synthetic-only"}})
        original = self.raw()
        self.key.unlink()
        api = TestClient(app, base_url="http://127.0.0.1:8000")
        self.addCleanup(api.close)
        for reply in (api.get("/api/settings"), api.put("/api/settings", json={"author": "sample"})):
            self.assertEqual(reply.status_code, 503)
            self.assertIn("Ajustes bloqueados", reply.json()["detail"])
            self.assertNotIn("synthetic-only", reply.text)
            self.assertNotIn(str(self.key), reply.text)
        self.assertEqual(self.raw(), original)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_public_key_file_is_rejected(self):
        self.key.chmod(0o644)
        with self.assertRaises(db.SettingsLocked):
            llm.save_settings({"author": "sample-user"})
        self.assertIsNone(db.query_one("SELECT 1 FROM kv"))
