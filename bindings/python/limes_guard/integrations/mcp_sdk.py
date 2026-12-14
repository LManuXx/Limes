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
        if item in {"read_resource", "get_prompt", "create_message"}:

            async def guarded(*args: Any, **kwargs: Any) -> Any:
                return await self._guarded_side_call(item, args, kwargs)

            return guarded
        return getattr(self._session, item)

    async def _guarded_side_call(
        self, method: str, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> Any:
        kind_map = {
            "read_resource": ("resource", "mcp::resource_read"),
            "get_prompt": ("prompt", "mcp::prompt_get"),
            "create_message": ("sampling", "sampling::createMessage"),
        }
        kind, default_target = kind_map.get(method, ("tool", method))
        payload: dict[str, Any] = {str(k): v for k, v in kwargs.items()}
        if args:
            if method == "read_resource" and "uri" not in payload:
                payload["uri"] = str(args[0])
            elif method == "get_prompt" and "name" not in payload:
                payload["name"] = str(args[0])
            else:
                payload["args"] = [str(a) for a in args]
        raw_target = default_target
        if method == "get_prompt" and isinstance(payload.get("name"), str) and "::" in payload["name"]:
            raw_target = payload["name"]
        target = _resolve_target(raw_target, self._namespace, self._name_map)
        before = self._guard.evaluate_call(target, payload, kind=kind)
        if not before.is_permitted:
            if self._raise_on_deny:
                if before.verdict == "REQUIRE_APPROVAL":
                    raise LimesApprovalRequired(before)
                raise LimesPolicyDenied(before)
            return {"isError": True, "verdict": before.verdict, "violation": before.violation}
        upstream = getattr(self._session, method)
        result = upstream(*args, **kwargs)
        if inspect.isawaitable(result):
            result = await result
        return self._finish(
            target,
            result if isinstance(result, dict) else {"result": str(result)},
            before.receipt,
            False,
            kind=kind,
        )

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
            if not err_out.is_permitted:
                if self._raise_on_deny:
                    raise LimesPolicyDenied(err_out) from None
                return {"isError": True, "verdict": err_out.verdict, "violation": err_out.violation}
            msg = (
                err_out.payload.get("error", "tool execution failed")
                if isinstance(err_out.payload, dict)
                else "tool execution failed"
            )
            raise RuntimeError(msg) from None

        if isinstance(res, dict):
            is_err = bool(res.get("isError", False))
            return self._finish(target, res, before.receipt, is_err)

        # Support MCP SDK CallToolResult dataclass / Pydantic objects via model_dump or content:
        is_err = bool(getattr(res, "isError", False))
        if hasattr(res, "model_dump"):
            return self._finish(target, res.model_dump(), before.receipt, is_err)
        return self._finish(target, {"result": str(res)}, before.receipt, is_err)

    def _finish(
        self, target: str, payload: Any, receipt: Any, is_error: bool, *, kind: str = "tool"
    ) -> Any:
        after = self._guard.evaluate_response(
            target, payload, receipt, is_error=is_error, kind=kind
        )
        if not after.is_permitted:
            if self._raise_on_deny:
                raise LimesPolicyDenied(after)
            return {"isError": True, "verdict": after.verdict, "violation": after.violation}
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
