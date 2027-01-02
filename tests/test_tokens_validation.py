"""Regression tests for numeric bounds validation in tokens.py."""

from __future__ import annotations

import unittest

from mcp_hitl_guard.tokens import InMemoryReplayStore, SignedConfirmationManager

_SECRET = "0123456789abcdef0123456789abcdef"


class TestTokensNumericValidation(unittest.TestCase):
    def test_manager_init_rejects_nan_bool_and_out_of_range_ttl(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf"), True, False, 0, -1, 3601):
            with self.subTest(ttl_seconds=bad):
                with self.assertRaisesRegex(ValueError, "ttl_seconds"):
                    SignedConfirmationManager(_SECRET, ttl_seconds=bad)  # type: ignore[arg-type]

    def test_manager_issue_rejects_nan_bool_and_out_of_range_ttl(self) -> None:
        mgr = SignedConfirmationManager(_SECRET, ttl_seconds=60.0)
        for bad in (float("nan"), float("inf"), float("-inf"), True, False, 0, -1, 3601):
            with self.subTest(ttl_seconds=bad):
                with self.assertRaisesRegex(ValueError, "ttl_seconds"):
                    mgr.issue(
                        tool_name="delete_item",
                        arguments={"id": 1},
                        workspace_id="ws-1",
                        actor_id="user-1",
                        ttl_seconds=bad,  # type: ignore[arg-type]
                    )

    def test_in_memory_replay_store_rejects_bool_float_and_non_positive_max_entries(self) -> None:
        for bad in (True, False, 1.5, 0, -1):
            with self.subTest(max_entries=bad):
                with self.assertRaisesRegex(ValueError, "max_entries"):
                    InMemoryReplayStore(max_entries=bad)  # type: ignore[arg-type]

    def test_valid_values_continue_to_work(self) -> None:
        store = InMemoryReplayStore(max_entries=10)
        mgr = SignedConfirmationManager(_SECRET, ttl_seconds=60, replay_store=store, clock=lambda: 100.0)
        challenge = mgr.issue(
            tool_name="delete_item",
            arguments={"id": 1},
            workspace_id="ws-1",
            actor_id="user-1",
            ttl_seconds=30.5,
        )
        self.assertEqual(challenge.expires_at, 130.5)


if __name__ == "__main__":
    unittest.main()
