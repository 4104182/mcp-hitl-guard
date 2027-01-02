"""Regression test for OverflowError on huge integer exp claims in CLI inspect."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

from mcp_hitl_guard.cli import main


def _make_token(claims: dict[str, object], secret: str = "test-secret") -> str:
    payload_bytes = json.dumps(claims, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode("ascii")
    digest = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256)
    sig = base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode("ascii")
    return f"hitl1.{payload_b64}.{sig}"


class CliExpOverflowTests(unittest.TestCase):
    def test_huge_integer_exp_fails_cleanly_without_overflow_error(self) -> None:
        token = _make_token(
            {
                "tool": "delete_item",
                "ws": "ws-1",
                "sub": "alice",
                "iat": 1_700_000_000,
                "exp": 10**400,
                "sha": "0" * 64,
            }
        )
        stdout = StringIO()
        stderr = StringIO()
        with (
            patch.dict(os.environ, {"HITL_SECRET": "test-secret"}),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = main(["inspect", "--json", "--secret-env", "HITL_SECRET", token])

        self.assertEqual(code, 1)
        payload = json.loads(stderr.getvalue())
        self.assertIn("exp", payload["error"])


if __name__ == "__main__":
    unittest.main()
