"""Regression tests for fail-closed policy evaluation in enforce_active_workspace."""

from __future__ import annotations

import unittest

from mcp_hitl_guard.scope import ScopeContext, UnauthorizedActionError, enforce_active_workspace


class _TruthyStringPolicy:
    def is_allowed(self, context: ScopeContext, permission: str) -> object:
        return "false"


class _TruthyDictPolicy:
    def is_allowed(self, context: ScopeContext, permission: str) -> object:
        return {"allowed": False}


class _RaisingPolicy:
    def is_allowed(self, context: ScopeContext, permission: str) -> bool:
        raise RuntimeError("policy backend unavailable")


class _AllowPolicy:
    def is_allowed(self, context: ScopeContext, permission: str) -> bool:
        return True


class ScopePolicyFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = ScopeContext(actor_id="alice", active_workspace_id="ws-1")

    def test_non_bool_truthy_policy_return_denies(self) -> None:
        for policy in (_TruthyStringPolicy(), _TruthyDictPolicy()):
            with self.subTest(policy=type(policy).__name__):
                with self.assertRaises(UnauthorizedActionError):
                    enforce_active_workspace(
                        self.ctx,
                        required_permission="docs:delete",
                        policy=policy,  # type: ignore[arg-type]
                    )

    def test_raising_policy_fails_closed_with_unauthorized_error(self) -> None:
        with self.assertRaises(UnauthorizedActionError):
            enforce_active_workspace(
                self.ctx,
                required_permission="docs:delete",
                policy=_RaisingPolicy(),
            )

    def test_exact_true_policy_allows(self) -> None:
        ws = enforce_active_workspace(
            self.ctx,
            required_permission="docs:delete",
            policy=_AllowPolicy(),
        )
        self.assertEqual(ws, "ws-1")


if __name__ == "__main__":
    unittest.main()
