"""Local SQLite backups, using only temporary databases."""
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime
from pathlib import Path
from unittest import mock

from app import db


class LocalStorageTests(unittest.TestCase):
    def test_same_second_backups_keep_both_snapshots(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "app.db")
            with closing(sqlite3.connect(path)) as conn, mock.patch.object(db, "_conn", conn), \
                    mock.patch.object(db, "datetime") as clock:
                conn.row_factory = sqlite3.Row
                clock.now.return_value = datetime(2026, 12, 21, 12, 0, 0)
                conn.execute("CREATE TABLE sample (value INTEGER)")
                for value in (1, 2):
                    conn.execute("INSERT INTO sample VALUES (?)", (value,))
                    conn.commit()
                    db._backup()

            copies = list(path.parent.glob("app.db.copia-*"))
            self.assertEqual(len(copies), 2)
            counts = []
            for copy in copies:
                if os.name == "posix":
                    self.assertEqual(copy.stat().st_mode & 0o077, 0)
                with closing(sqlite3.connect(copy)) as snapshot:
                    counts.append(snapshot.execute("SELECT COUNT(*) FROM sample").fetchone()[0])
            self.assertCountEqual(counts, [1, 2])
