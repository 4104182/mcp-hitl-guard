"""Regression tests for SafeXlsxView.from_path() symlink, FIFO, and FD-guard safety."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mcp_hitl_guard.contrib.xlsx_view import SafeXlsxView


class TestSafeXlsxViewNofollow(unittest.TestCase):
    def test_rejects_symlink_without_following(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.xlsx"
            target.write_bytes(b"not-a-zip")
            link = root / "link.xlsx"
            link.symlink_to(target)

            with self.assertRaisesRegex(ValueError, "symlink"):
                SafeXlsxView.from_path(link)

    def test_rejects_fifo_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo not available")
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "pipe.xlsx"
            os.mkfifo(fifo)

            with self.assertRaisesRegex(ValueError, "regular file"):
                SafeXlsxView.from_path(fifo)

    def test_closes_fd_when_fdopen_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.xlsx"
            path.write_bytes(b"dummy")
            closed: list[int] = []
            real_close = os.close

            def tracking_close(fd: int) -> None:
                closed.append(fd)
                real_close(fd)

            with (
                mock.patch("mcp_hitl_guard.contrib.xlsx_view.os.fdopen", side_effect=OSError("boom")),
                mock.patch("mcp_hitl_guard.contrib.xlsx_view.os.close", side_effect=tracking_close),
            ):
                with self.assertRaises(ValueError):
                    SafeXlsxView.from_path(path)

            self.assertEqual(len(closed), 1)

    def test_passes_nofollow_and_cloexec_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.xlsx"
            path.write_bytes(b"dummy")
            seen_flags: list[int] = []
            real_open = os.open

            def tracking_open(p, flags, *args, **kwargs):
                seen_flags.append(flags)
                return real_open(p, flags, *args, **kwargs)

            with mock.patch("mcp_hitl_guard.contrib.xlsx_view.os.open", side_effect=tracking_open):
                with self.assertRaises(ValueError):
                    SafeXlsxView.from_path(path)

            self.assertEqual(len(seen_flags), 1)
            for flag_name in ("O_NOFOLLOW", "O_NONBLOCK", "O_NOCTTY", "O_CLOEXEC"):
                flag = getattr(os, flag_name, 0)
                if flag:
                    self.assertTrue(seen_flags[0] & flag, f"missing {flag_name}")


if __name__ == "__main__":
    unittest.main()
