"""Databases created by an earlier version are upgraded when opened."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from database import Database


class TestUpgrade(unittest.TestCase):
    def test_version_1_gets_the_new_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.db"
            Database(path)
            conn = sqlite3.connect(path)
            for table, column in (("session_keys", "signer_id"), ("session_keys", "signature"), ("messages", "read_at")):
                conn.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
            conn.execute("PRAGMA user_version = 1")
            conn.commit()
            conn.close()
            db = Database(path)
            names = {r["name"] for t in ("session_keys", "messages") for r in db.query_all(f"PRAGMA table_info({t})")}
            self.assertLessEqual({"signer_id", "signature", "read_at"}, names)
            self.assertEqual(db.query_one("PRAGMA user_version")[0], 2)


if __name__ == "__main__":
    unittest.main()
