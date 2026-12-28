"""Display-only safeguards for the default approval summary."""

from __future__ import annotations

import pytest

from mcp_hitl_guard.decorators import guard_mcp_write
from mcp_hitl_guard.scope import ScopeContext
from mcp_hitl_guard.tokens import PayloadMismatchError, SignedConfirmationManager


def _ctx() -> ScopeContext:
    return ScopeContext(actor_id="alice", active_workspace_id="ws_main")


@pytest.fixture
def manager() -> SignedConfirmationManager:
    return SignedConfirmationManager(secret="unit-test-secret-key-0123456789")


def test_default_and_custom_redactions_do_not_change_binding(
    manager: SignedConfirmationManager,
) -> None:
    @guard_mcp_write(manager, context_getter=_ctx, redact_params={"PIN"})
    def pay(account: str, api_key: str, pin: str, confirmation_token: str | None = None) -> str:
        return account

    challenge = pay("alice", "original", "1234")
    assert challenge["summary"] == (
        "Approve pay(account='alice', api_key='[REDACTED]', pin='[REDACTED]')"
    )
    with pytest.raises(PayloadMismatchError):
        pay("alice", "changed", "1234", confirmation_token=challenge["confirmation_token"])
    new = pay("alice", "original", "1234")
    assert pay("alice", "original", "1234", confirmation_token=new["confirmation_token"]) == "alice"


async def test_default_async_summary_masks_credentials(manager: SignedConfirmationManager) -> None:
    @guard_mcp_write(manager, context_getter=_ctx)
    async def write(
        Password: str, auth_token: str, client_secret: str, confirmation_token: str | None = None
    ) -> None:
        pass

    challenge = await write("sample-a", "sample-b", "sample-c")
    assert "sample" not in challenge["summary"]
    assert challenge["summary"].count("[REDACTED]") == 3


def test_strip_controls_and_limit_preview(manager: SignedConfirmationManager) -> None:
    @guard_mcp_write(manager, context_getter=_ctx)
    def write(note: str, confirmation_token: str | None = None) -> None:
        pass

    summary = write("\x1b[31mred\x1b[0m\ntext\there\x00\u202e")["summary"]
    assert summary == "Approve write(note='red text here')"
    long = write("a" * 1000)["summary"]
    assert long.endswith("...)")
    assert len(long) <= len("Approve write(note=)") + 80


def test_total_preview_is_bounded(manager: SignedConfirmationManager) -> None:
    @guard_mcp_write(manager, context_getter=_ctx)
    def write(a: str, b: str, c: str, d: str, confirmation_token: str | None = None) -> None:
        pass

    summary = write(*(["x" * 1000] * 4))["summary"]
    assert len(summary) <= 300
    assert summary.endswith("...")


def test_custom_summary_is_unchanged(manager: SignedConfirmationManager) -> None:
    @guard_mcp_write(manager, context_getter=_ctx, summary_builder=lambda args: args["password"])
    def write(password: str, confirmation_token: str | None = None) -> None:
        pass

    value = "custom\n" + "x" * 400
    assert write(value)["summary"] == value


def test_nested_values_are_redacted_without_mutation(manager: SignedConfirmationManager) -> None:
    @guard_mcp_write(manager, context_getter=_ctx, redact_params="pin")
    def write(items: list[dict[str, str]], confirmation_token: str | None = None) -> str:
        return items[0]["pin"]

    data = [{"pin": "1234", "API_KEY": "private", "name": "alice"}]
    challenge = write(data)
    assert challenge["summary"].count("[REDACTED]") == 2
    assert "alice" in challenge["summary"]
    assert data[0]["API_KEY"] == "private"
    assert write(data, confirmation_token=challenge["confirmation_token"]) == "1234"


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
        "Authorization",
        "credential",
        "access_token",
        "other_secret",
        "db_password",
        "vendor_API_KEY",
    ],
)
def test_sensitive_keys_in_keyword_arguments(name: str, manager: SignedConfirmationManager) -> None:
    @guard_mcp_write(manager, context_getter=_ctx)
    def write(confirmation_token: str | None = None, **options: str) -> None:
        pass

    summary = write(**{name: "hidden"})["summary"]
    assert "[REDACTED]" in summary
    assert "hidden" not in summary
