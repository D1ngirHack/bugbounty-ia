"""Old plain secrets in the database and its backups get encrypted once the key is set.

Only temporary files, synthetic secrets and temporary keys.
"""
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from app import browser, db

API_KEY = "sk-sintetica-0123456789"
SECRET = "Contr4seña-sintética!"


class SealExistingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.main = self.dir / "app.db"
        conn = sqlite3.connect(self.main, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(db.SCHEMA)
        self.addCleanup(conn.close)
        self.enter(patch.object(db, "_conn", conn))
        self.key = self.dir.parent / f"{self.dir.name}.key"  # outside the data folder
        self.key.write_bytes(Fernet.generate_key())
        self.key.chmod(0o600)
        self.addCleanup(self.key.unlink, missing_ok=True)
        self.project = db.insert("projects", {"name": "Tienda", "platform": "otro"})

    def enter(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def plain_secrets(self):
        """Settings and a test account saved before the key existed."""
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BUGBOUNTY_KEY_FILE", None)
            db.set_setting("settings", {"openai": {"api_key": API_KEY}})
            browser.new_account(self.project, "A", password=SECRET)

    def backup(self):
        db._backup()
        return next(self.dir.glob("app.db.copia-*"))

    def with_key(self):
        self.enter(patch.dict(os.environ, BUGBOUNTY_KEY_FILE=str(self.key)))

    def test_main_database_and_backups_are_sealed_without_leftovers(self):
        self.plain_secrets()
        copy = self.backup()
        self.with_key()
        result = db.seal_existing()
        self.assertEqual(result, {"database": 2, "copies": 1})
        for path in (self.main, copy):
            with self.subTest(file=path.name):
                raw = path.read_bytes()
                self.assertNotIn(API_KEY.encode(), raw)
                self.assertNotIn(SECRET.encode(), raw)
        self.assertEqual(db.get_setting("settings")["openai"]["api_key"], API_KEY)
        self.assertEqual(browser.accounts(self.project["id"])[0]["password"], SECRET)
        with closing(sqlite3.connect(copy)) as c:
            sealed = c.execute("SELECT value FROM kv WHERE key = 'settings'").fetchone()[0]
            password = c.execute("SELECT password FROM accounts").fetchone()[0]
        self.assertEqual(json.loads(db.unseal(sealed))["openai"]["api_key"], API_KEY)
        self.assertEqual(db.unseal(password), SECRET)

    def test_second_run_changes_nothing(self):
        self.plain_secrets()
        self.backup()
        self.with_key()
        db.seal_existing()
        self.assertEqual(db.seal_existing(), {"database": 0, "copies": 0})

    def test_without_key_variable_nothing_is_touched(self):
        self.plain_secrets()
        copy = self.backup()
        before = copy.read_bytes()
        self.assertEqual(db.seal_existing(), {"database": 0, "copies": 0})
        self.assertEqual(copy.read_bytes(), before)

    def test_old_backup_without_accounts_table(self):
        with closing(sqlite3.connect(self.dir / "app.db.copia-20250101-000000")) as old:
            old.execute("CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT)")
            old.execute("INSERT INTO kv VALUES ('settings', ?)", (json.dumps({"x": API_KEY}),))
            old.commit()
        self.with_key()
        self.assertEqual(db.seal_existing()["copies"], 1)
        self.assertNotIn(API_KEY.encode(), (self.dir / "app.db.copia-20250101-000000").read_bytes())

    def test_unreadable_copy_is_skipped(self):
        (self.dir / "app.db.copia-roto").write_bytes(b"esto no es sqlite")
        self.with_key()
        self.assertEqual(db.seal_existing(), {"database": 0, "copies": 0})

    def test_secure_delete_is_on(self):
        db.init_db()
        self.assertEqual(db._conn.execute("PRAGMA secure_delete").fetchone()[0], 1)


class PrefixTests(unittest.TestCase):
    def test_plain_values_that_look_encrypted_survive(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BUGBOUNTY_KEY_FILE", None)
            for value in ("fernet:v1:abc", "plain:v1:abc", "fernet:", "normal", ""):
                with self.subTest(value=value):
                    self.assertEqual(db.unseal(db.seal(value)), value)

    def test_with_key_even_prefix_like_values_are_encrypted(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp).parent / f"{Path(tmp).name}.key"
            key.write_bytes(Fernet.generate_key())
            key.chmod(0o600)
            self.addCleanup(key.unlink, missing_ok=True)
            with patch.dict(os.environ, BUGBOUNTY_KEY_FILE=str(key)):
                for value in ("fernet:v1:abc", "plain:v1:abc"):
                    with self.subTest(value=value):
                        sealed = db.seal(value)
                        self.assertNotIn("abc", sealed)
                        self.assertEqual(db.unseal(sealed), value)


if __name__ == "__main__":
    unittest.main()
