"""Contract tests for GitHub Actions workflow hardening."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"


def test_ci_workflow_hardened() -> None:
    text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert "contents: read" in text
    assert "timeout-minutes:" in text
    assert "persist-credentials: false" in text


def test_publish_workflow_hardened() -> None:
    text = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    assert text.count("timeout-minutes:") >= 2
    assert "persist-credentials: false" in text
