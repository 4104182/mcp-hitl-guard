"""Zero-dependency SQLite WAL persistent replay store for local MCP servers."""

from __future__ import annotations

import errno
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import TracebackType

_DELETE_EXPIRED = "DELETE FROM redeemed_nonces WHERE expires_at <= ?"



def _ensure_private_sqlite_file(path: Path) -> None:
    """Ensure a file-backed SQLite database is a regular non-symlink with mode 0o600."""
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("SQLite replay store path must not be a symlink.") from exc
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("SQLite replay store path must be a regular file.")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


class SQLiteReplayStore:
    """Thread-safe SQLite WAL persistent replay store with lazy expiration pruning."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 0
        ):
            raise ValueError("busy_timeout_ms must be a non-negative integer")

        self._db_path: str = str(db_path)
        self._clock: Callable[[], float] = clock
        self._lock = threading.Lock()
        self._closed = False

        is_uri = self._db_path.startswith("file:")
        if self._db_path != ":memory:" and not is_uri:
            db_file = Path(self._db_path)
            db_file.parent.mkdir(parents=True, exist_ok=True)
            _ensure_private_sqlite_file(db_file)

        self._conn: sqlite3.Connection = sqlite3.connect(
            self._db_path,
            uri=is_uri,
            check_same_thread=False,
        )
        try:
            with self._lock:
                self._conn.execute(f"PRAGMA busy_timeout={busy_timeout_ms};")
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS redeemed_nonces (
                        nonce TEXT PRIMARY KEY,
                        expires_at REAL NOT NULL
                    )
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_redeemed_nonces_expires_at
                    ON redeemed_nonces (expires_at)
                    """
                )
                self._conn.commit()
        except BaseException:
            self._conn.close()
            raise

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        """Record `nonce` until `expires_at`; return True if fresh or False if replayed."""
        now = self._clock()
        with self._lock, self._conn:
            self._conn.execute(_DELETE_EXPIRED, (now,))
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO redeemed_nonces(nonce, expires_at) VALUES (?, ?)",
                (nonce, float(expires_at)),
            )
            return cursor.rowcount == 1

    def prune_expired(self, *, now: float | None = None) -> int:
        """Delete nonces expiring at or before `now` and return the number removed."""
        cutoff = self._clock() if now is None else now
        with self._lock, self._conn:
            return self._conn.execute(_DELETE_EXPIRED, (cutoff,)).rowcount

    def active_count(self, *, now: float | None = None) -> int:
        """Count nonces expiring strictly after `now` without modifying the store."""
        cutoff = self._clock() if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM redeemed_nonces WHERE expires_at > ?",
                (cutoff,),
            ).fetchone()
            return int(row[0])

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> SQLiteReplayStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
