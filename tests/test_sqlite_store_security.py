"""Security regression tests for SQLiteReplayStore."""

from __future__ import annotations

import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mcp_hitl_guard.contrib.sqlite_store import SQLiteReplayStore


class TestSQLiteReplayStoreSecurity(unittest.TestCase):
    def test_creates_private_0600_database_file(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX file mode check")
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "replay.db"
            with SQLiteReplayStore(db_file) as store:
                self.assertTrue(store.mark_used("n1", 9_999_999_999.0))
            mode = stat.S_IMODE(db_file.stat().st_mode)
            self.assertEqual(mode, 0o600)

    def test_rejects_symlink_database_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.db"
            target.write_bytes(b"")
            link = root / "replay.db"
            link.symlink_to(target)

            with self.assertRaisesRegex(ValueError, "symlink"):
                SQLiteReplayStore(link)

    def test_rejects_fifo_database_path_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo not available")
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "replay.db"
            os.mkfifo(fifo)

            with self.assertRaisesRegex(ValueError, "regular file"):
                SQLiteReplayStore(fifo)

    def test_rejects_bool_and_non_int_busy_timeout_ms(self) -> None:
        for bad in (True, False, 1.5, -1):
            with self.assertRaisesRegex(ValueError, "busy_timeout_ms"):
                SQLiteReplayStore(":memory:", busy_timeout_ms=bad)  # type: ignore[arg-type]

    def test_closes_connection_when_init_pragma_fails(self) -> None:
        real_conn = sqlite3.connect(":memory:")
        closed = False

        class FailingConn:
            def execute(self, sql: str, *args, **kwargs):
                if "journal_mode" in sql:
                    raise sqlite3.OperationalError("boom")
                return real_conn.execute(sql, *args, **kwargs)

            def commit(self) -> None:
                real_conn.commit()

            def close(self) -> None:
                nonlocal closed
                closed = True
                real_conn.close()

        with mock.patch(
            "mcp_hitl_guard.contrib.sqlite_store.sqlite3.connect",
            return_value=FailingConn(),
        ):
            with self.assertRaises(sqlite3.OperationalError):
                SQLiteReplayStore(":memory:")

        self.assertTrue(closed)


if __name__ == "__main__":
    unittest.main()
