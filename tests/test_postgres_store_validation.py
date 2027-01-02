"""Regression tests for strict nonce and finite timestamp validation in PostgresReplayStore."""

from __future__ import annotations

import math
import unittest
from contextlib import nullcontext

from mcp_hitl_guard.contrib.postgres import PostgresReplayStore


class _FakeCursor:
    def __init__(self, executed: list[tuple[str, tuple[object, ...] | None]]) -> None:
        self._executed = executed
        self.rowcount = 1

    def execute(self, query: str, params: tuple[object, ...] | None = None) -> object:
        self._executed.append((query, params))
        return None


class _FakeConnection:
    def __init__(self) -> None:
        self.autocommit = True
        self.executed: list[tuple[str, tuple[object, ...] | None]] = []

    def transaction(self) -> object:
        return nullcontext()

    def cursor(self) -> object:
        return nullcontext(_FakeCursor(self.executed))

    def close(self) -> None:
        pass


class PostgresStoreValidationTests(unittest.TestCase):
    def test_rejects_bool_and_non_finite_expires_at_without_querying(self) -> None:
        conn = _FakeConnection()
        store = PostgresReplayStore(conn, clock=lambda: 100.0, initialize_schema=False)
        for bad in (True, False, math.nan, math.inf, -math.inf):
            with self.subTest(expires_at=bad):
                with self.assertRaises(ValueError):
                    store.mark_used("nonce-1", bad)
        self.assertEqual(conn.executed, [])

    def test_rejects_non_finite_clock_without_deleting_nonces(self) -> None:
        conn = _FakeConnection()
        store = PostgresReplayStore(conn, clock=lambda: math.inf, initialize_schema=False)
        with self.assertRaises(ValueError):
            store.mark_used("nonce-1", 200.0)
        self.assertEqual(conn.executed, [])

    def test_rejects_blank_nonce_without_querying(self) -> None:
        conn = _FakeConnection()
        store = PostgresReplayStore(conn, clock=lambda: 100.0, initialize_schema=False)
        for bad in ("", "   "):
            with self.subTest(nonce=bad):
                with self.assertRaises(ValueError):
                    store.mark_used(bad, 200.0)
        self.assertEqual(conn.executed, [])

    def test_valid_mark_used_executes_delete_and_insert(self) -> None:
        conn = _FakeConnection()
        store = PostgresReplayStore(conn, clock=lambda: 100.0, initialize_schema=False)
        self.assertTrue(store.mark_used("nonce-ok", 200.5))
        self.assertEqual(len(conn.executed), 2)
        self.assertEqual(conn.executed[0][1], (100.0,))
        self.assertEqual(conn.executed[1][1], ("nonce-ok", 200.5))


if __name__ == "__main__":
    unittest.main()
