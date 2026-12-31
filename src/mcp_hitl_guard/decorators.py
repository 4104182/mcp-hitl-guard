"""Drop-in sync and async decorators protecting mutating MCP / FastMCP tools."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Collection, Mapping
from typing import Any

from mcp_hitl_guard.scope import AccessPolicy, ScopeContext, enforce_active_workspace
from mcp_hitl_guard.tokens import SignedConfirmationManager, _strip_display_controls

_SENSITIVE_NAMES = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
        "authorization",
        "credential",
    }
)
_SENSITIVE_SUFFIXES = ("_token", "_secret", "_password", "_api_key")


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _display_value(value: Any, redactions: frozenset[str]) -> Any:
    """Build a display copy, including nested JSON arguments and **kwargs."""
    if isinstance(value, str):
        return _strip_display_controls(value)
    if isinstance(value, Mapping):
        return {
            key: "[REDACTED]"
            if str(key).casefold() in redactions
            or str(key).casefold().endswith(_SENSITIVE_SUFFIXES)
            else _display_value(item, redactions)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_display_value(item, redactions) for item in value]
    if isinstance(value, tuple):
        return tuple(_display_value(item, redactions) for item in value)
    return value


def _bind_clean_arguments(
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    token_param: str,
) -> tuple[str | None, dict[str, Any]]:
    bound = sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    raw_token = bound.arguments.get(token_param)
    if raw_token is not None and not isinstance(raw_token, str):
        raise TypeError(f"{token_param} must be str | None, got {type(raw_token).__name__}.")
    token = raw_token.strip() if isinstance(raw_token, str) and raw_token.strip() else None
    payload_args = {k: v for k, v in bound.arguments.items() if k != token_param}
    return token, payload_args


def _render_summary(
    tool_name: str,
    payload_args: Mapping[str, Any],
    summary_builder: Callable[[Mapping[str, Any]], str] | None,
    redactions: frozenset[str],
) -> str:
    if summary_builder is not None:
        return summary_builder(payload_args)
    display = _display_value(payload_args, redactions)
    preview = ", ".join(f"{k}={_clip(repr(v), 80)}" for k, v in display.items())
    return _clip(_strip_display_controls(f"Approve {tool_name}({preview})"), 300)


def guard_mcp_write(
    manager: SignedConfirmationManager,
    *,
    context_getter: Callable[[], ScopeContext],
    tool_name: str | None = None,
    required_permission: str | None = None,
    policy: AccessPolicy | None = None,
    workspace_param: str = "workspace_id",
    override_stale_memory: bool = False,
    token_param: str = "confirmation_token",
    summary_builder: Callable[[Mapping[str, Any]], str] | None = None,
    redact_params: Collection[str] | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Protect a sync or async MCP tool with workspace scope checks and signed human confirmation.

    When the wrapped tool is invoked without a non-empty `confirmation_token`, the underlying
    function does NOT execute; instead, a structured confirmation challenge dictionary is
    returned. When invoked again with `confirmation_token`, the signature, TTL, active
    workspace, actor identity, exact canonical arguments, and single-use nonce are verified
    before executing the tool.

    The default summary hides common credential names and any additional names
    in ``redact_params``. A custom ``summary_builder`` receives the original arguments.
    """
    extra = (redact_params,) if isinstance(redact_params, str) else (redact_params or ())
    redactions = _SENSITIVE_NAMES.union(name.casefold() for name in extra)

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        resolved_name = tool_name or fn.__name__
        sig = inspect.signature(fn)
        if token_param not in sig.parameters:
            raise ValueError(
                f"Guarded MCP tool {resolved_name!r} must accept a "
                f"{token_param!r} keyword parameter (defaulting to None)."
            )

        def _precheck(
            args: tuple[Any, ...], kwargs: dict[str, Any]
        ) -> tuple[dict[str, Any] | None, tuple[Any, ...], dict[str, Any]]:
            ctx = context_getter()
            token, payload_args = _bind_clean_arguments(sig, args, kwargs, token_param=token_param)

            if workspace_param in payload_args:
                req_ws_raw = payload_args.get(workspace_param)
                if req_ws_raw is not None and not isinstance(req_ws_raw, str):
                    raise TypeError(
                        f"{workspace_param} must be str | None, got {type(req_ws_raw).__name__}."
                    )
                req_ws = req_ws_raw
            else:
                req_ws = None
            pinned_ws = enforce_active_workspace(
                ctx,
                requested_workspace_id=req_ws,
                override_stale_memory=override_stale_memory,
                required_permission=required_permission,
                policy=policy,
            )

            call_args = args
            call_kwargs = dict(kwargs)
            if workspace_param in sig.parameters:
                payload_args[workspace_param] = pinned_ws
                param_names = list(sig.parameters)
                ws_pos = param_names.index(workspace_param)
                if ws_pos < len(call_args) and sig.parameters[workspace_param].kind in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                ):
                    args_list = list(call_args)
                    args_list[ws_pos] = pinned_ws
                    call_args = tuple(args_list)
                elif workspace_param in call_kwargs or override_stale_memory:
                    call_kwargs[workspace_param] = pinned_ws

            if token is None:
                challenge = manager.issue(
                    tool_name=resolved_name,
                    arguments=payload_args,
                    workspace_id=pinned_ws,
                    actor_id=ctx.actor_id,
                )
                summary = _render_summary(resolved_name, payload_args, summary_builder, redactions)
                return challenge.to_mcp_response(summary=summary), call_args, call_kwargs

            manager.verify_and_redeem(
                token,
                tool_name=resolved_name,
                arguments=payload_args,
                workspace_id=pinned_ws,
                actor_id=ctx.actor_id,
            )
            return None, call_args, call_kwargs

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                challenge_resp, clean_args, clean_kwargs = _precheck(args, kwargs)
                if challenge_resp is not None:
                    return challenge_resp
                return await fn(*clean_args, **clean_kwargs)

            return async_wrapper

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            challenge_resp, clean_args, clean_kwargs = _precheck(args, kwargs)
            if challenge_resp is not None:
                return challenge_resp
            return fn(*clean_args, **clean_kwargs)

        return sync_wrapper

    return decorator
