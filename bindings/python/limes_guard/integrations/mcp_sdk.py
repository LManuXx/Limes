"""In-process wrapper for the official MCP Python SDK `ClientSession`."""

from __future__ import annotations

import inspect
from typing import Any, Mapping

from ..guard import LimesApprovalRequired, LimesGuard, LimesPolicyDenied


def _resolve_target(
    tool_name: str,
    namespace: str | None,
    name_map: Mapping[str, str] | None,
) -> str:
    if name_map and tool_name in name_map:
        return name_map[tool_name]
    if "::" in tool_name or not namespace:
        return tool_name
    return f"{namespace}::{tool_name}"


class GuardedMcpClientSession:
    """Wraps an MCP `ClientSession` with deterministic LIMES enforcement."""

    def __init__(
        self,
        guard: LimesGuard,
        session: Any,
        *,
        namespace: str | None = None,
        name_map: Mapping[str, str] | None = None,
        raise_on_deny: bool = True,
    ) -> None:
        self._guard = guard
        self._session = session
        self._namespace = namespace
        self._name_map = name_map
        self._raise_on_deny = raise_on_deny

    def __getattr__(self, item: str) -> Any:
        return getattr(self._session, item)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        target = _resolve_target(name, self._namespace, self._name_map)
        args = dict(arguments or {})
        before = self._guard.evaluate_call(target, args)
        if not before.is_permitted:
            if self._raise_on_deny:
                if before.verdict == "REQUIRE_APPROVAL":
                    raise LimesApprovalRequired(before)
                raise LimesPolicyDenied(before)
            return {
                "isError": True,
                "verdict": before.verdict,
                "violation": before.violation,
            }

        hydrated = before.payload if isinstance(before.payload, dict) else args
        try:
            res = self._session.call_tool(name, arguments=hydrated)
            if inspect.isawaitable(res):
                res = await res
        except Exception as exc:
            err_out = self._guard.evaluate_response(
                target, {"error": str(exc)}, before.receipt, is_error=True
            )
            msg = (
                err_out.payload.get("error", str(exc))
                if isinstance(err_out.payload, dict)
                else str(exc)
            )
            raise RuntimeError(msg) from None

        if isinstance(res, dict):
            is_err = bool(res.get("isError", False))
            after = self._guard.evaluate_response(target, res, before.receipt, is_error=is_err)
            return after.payload

        # Support MCP SDK CallToolResult dataclass / Pydantic objects via model_dump or content:
        is_err = bool(getattr(res, "isError", False))
        if hasattr(res, "model_dump"):
            dumped = res.model_dump()
            after = self._guard.evaluate_response(target, dumped, before.receipt, is_error=is_err)
            return after.payload
        after = self._guard.evaluate_response(
            target, {"result": str(res)}, before.receipt, is_error=is_err
        )
        return after.payload


def guard_mcp_session(
    guard: LimesGuard,
    session: Any,
    *,
    namespace: str | None = None,
    name_map: Mapping[str, str] | None = None,
    raise_on_deny: bool = True,
) -> GuardedMcpClientSession:
    """Wraps an MCP Python SDK `ClientSession` with `guard`."""
    return GuardedMcpClientSession(
        guard,
        session,
        namespace=namespace,
        name_map=name_map,
        raise_on_deny=raise_on_deny,
    )
