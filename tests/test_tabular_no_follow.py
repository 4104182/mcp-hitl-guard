"""Regression tests for SafeTabularView.from_path symlink rejection."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from mcp_hitl_guard.tabular import SafeTabularView


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW not supported on this platform")
def test_from_path_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "data.csv"
    target.write_text("name,value\nalice,1\n", encoding="utf-8")
    link = tmp_path / "link.csv"
    try:
        link.symlink_to(target)
    except (NotImplementedError, OSError):
        pytest.skip("symlinks not permitted in this environment")

    with pytest.raises(ValueError, match="symlink"):
        SafeTabularView.from_path(link)
