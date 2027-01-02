"""Regression tests for exact True check in CasbinPolicy.is_allowed."""

from __future__ import annotations

import unittest

from mcp_hitl_guard.contrib.casbin_policy import CasbinPolicy
from mcp_hitl_guard.scope import ScopeContext


class _StaticEnforcer:
    def __init__(self, result: object) -> None:
        self._result = result

    def enforce(self, subject: str, domain: str, action: str) -> object:
        return self._result


class CasbinPolicyExactBoolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = ScopeContext(actor_id="alice", active_workspace_id="ws-1")

    def test_non_bool_truthy_enforce_result_denies(self) -> None:
        for result in ("false", "deny", 1, {"allow": False}, ["x"]):
            with self.subTest(result=result):
                policy = CasbinPolicy(_StaticEnforcer(result))  # type: ignore[arg-type]
                self.assertFalse(policy.is_allowed(self.ctx, "docs:delete"))

    def test_exact_true_allows_and_false_denies(self) -> None:
        self.assertTrue(CasbinPolicy(_StaticEnforcer(True)).is_allowed(self.ctx, "docs:delete"))  # type: ignore[arg-type]
        self.assertFalse(CasbinPolicy(_StaticEnforcer(False)).is_allowed(self.ctx, "docs:delete"))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
