"""Regression tests for strict int/finite validation in RedisReplayStore."""

from __future__ import annotations

import math
import unittest

from mcp_hitl_guard.contrib.redis_store import RedisReplayStore


class _FakeRedis:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, bool, int | None]] = []

    def set(self, name: str, value: str, *, px: int | None = None, nx: bool = False) -> object:
        self.calls.append((name, value, nx, px))
        return True


class RedisStoreValidationTests(unittest.TestCase):
    def test_rejects_bool_and_float_ttl_options(self) -> None:
        client = _FakeRedis()
        for bad in (True, False, 1.5, 1000.0):
            with self.subTest(min_ttl_ms=bad):
                with self.assertRaises(ValueError):
                    RedisReplayStore(client, min_ttl_ms=bad)  # type: ignore[arg-type]
        for bad in (True, False, 0.5, 10.0):
            with self.subTest(ttl_margin_ms=bad):
                with self.assertRaises(ValueError):
                    RedisReplayStore(client, ttl_margin_ms=bad)  # type: ignore[arg-type]

    def test_rejects_bool_and_non_finite_expires_at(self) -> None:
        client = _FakeRedis()
        store = RedisReplayStore(client, clock=lambda: 100.0)
        for bad in (True, False, math.nan, math.inf, -math.inf):
            with self.subTest(expires_at=bad):
                with self.assertRaises(ValueError):
                    store.mark_used("nonce-1", bad)
        self.assertEqual(client.calls, [])

    def test_valid_call_still_records_with_expected_px(self) -> None:
        client = _FakeRedis()
        store = RedisReplayStore(client, min_ttl_ms=1000, ttl_margin_ms=250, clock=lambda: 100.0)
        self.assertTrue(store.mark_used("nonce-ok", 102.5))
        self.assertEqual(client.calls, [("mcp_hitl_guard:replay:nonce-ok", "1", True, 2750)])


if __name__ == "__main__":
    unittest.main()
