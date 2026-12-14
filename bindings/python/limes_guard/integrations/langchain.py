"""Drop-in LangChain / LangGraph tool adapter for LIMES (`guard_langchain_tools`).

Wraps any LangChain `BaseTool` / `StructuredTool` (or duck-typed equivalent
exposing `.name` plus `invoke`/`_run` and optional `ainvoke`/`_arun`) without
requiring `langchain-core` as a mandatory runtime dependency.
"""

from __future__ import annotations

import copy
from typing import Any, Iterable, Mapping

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


def _normalize_input(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if raw is None:
        return {}
    return {"input": raw}


class GuardedLangChainTool:
    """Proxy wrapping a LangChain tool with deterministic LIMES enforcement."""

    def __init__(
        self,
        guard: LimesGuard,
        inner: Any,
        target: str,
        *,
        raise_on_deny: bool = True,
    ) -> None:
        self._guard = guard
        self._inner = inner
        self._target = target
        self._raise_on_deny = raise_on_deny

        self.name: str = getattr(inner, "name", target)
        self.description: str = getattr(inner, "description", "")
        self.args_schema: Any = getattr(inner, "args_schema", None)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._inner, item)

    def _call_inner_sync(self, hydrated: dict[str, Any], orig_input: Any, config: Any) -> Any:
        if hasattr(self._inner, "invoke"):
            call_arg = hydrated if isinstance(orig_input, dict) else hydrated.get("input", orig_input)
            if config is not None:
                return self._inner.invoke(call_arg, config=config)
            return self._inner.invoke(call_arg)
        if hasattr(self._inner, "_run"):
            return self._inner._run(**hydrated)
        if callable(self._inner):
            return self._inner(**hydrated)
        raise TypeError(f"Tool '{self.name}' is not invokable")

    async def _call_inner_async(
        self, hydrated: dict[str, Any], orig_input: Any, config: Any
    ) -> Any:
        if hasattr(self._inner, "ainvoke"):
            call_arg = hydrated if isinstance(orig_input, dict) else hydrated.get("input", orig_input)
            if config is not None:
                return await self._inner.ainvoke(call_arg, config=config)
            return await self._inner.ainvoke(call_arg)
        if hasattr(self._inner, "_arun"):
            return await self._inner._arun(**hydrated)
        return self._call_inner_sync(hydrated, orig_input, config)

    def invoke(self, tool_input: Any, config: Any = None, **_kwargs: Any) -> Any:
        args = _normalize_input(tool_input)
        before = self._guard.evaluate_call(self._target, args)
        if not before.is_permitted:
            if self._raise_on_deny:
                if before.verdict == "REQUIRE_APPROVAL":
                    raise LimesApprovalRequired(before)
                raise LimesPolicyDenied(before)
            return {"limes_denied": True, "verdict": before.verdict, "violation": before.violation}

        hydrated = before.payload if isinstance(before.payload, dict) else copy.deepcopy(args)
        try:
            raw_res = self._call_inner_sync(hydrated, tool_input, config)
        except Exception as exc:
            err_out = self._guard.evaluate_response(
                self._target,
                {"error": str(exc)},
                before.receipt,
                is_error=True,
            )
            if not err_out.is_permitted:
                if self._raise_on_deny:
                    raise LimesPolicyDenied(err_out) from None
                return {"limes_denied": True, "verdict": err_out.verdict, "violation": err_out.violation}
            msg = (
                err_out.payload.get("error", "tool execution failed")
                if isinstance(err_out.payload, dict)
                else "tool execution failed"
            )
            raise RuntimeError(msg) from None

        after = self._guard.evaluate_response(self._target, raw_res, before.receipt, is_error=False)
        if not after.is_permitted:
            if self._raise_on_deny:
                raise LimesPolicyDenied(after)
            return {"limes_denied": True, "verdict": after.verdict, "violation": after.violation}
        return after.payload

    async def ainvoke(self, tool_input: Any, config: Any = None, **_kwargs: Any) -> Any:
        args = _normalize_input(tool_input)
        before = self._guard.evaluate_call(self._target, args)
        if not before.is_permitted:
            if self._raise_on_deny:
                if before.verdict == "REQUIRE_APPROVAL":
                    raise LimesApprovalRequired(before)
                raise LimesPolicyDenied(before)
            return {"limes_denied": True, "verdict": before.verdict, "violation": before.violation}

        hydrated = before.payload if isinstance(before.payload, dict) else copy.deepcopy(args)
        try:
            raw_res = await self._call_inner_async(hydrated, tool_input, config)
        except Exception as exc:
            err_out = self._guard.evaluate_response(
                self._target,
                {"error": str(exc)},
                before.receipt,
                is_error=True,
            )
            if not err_out.is_permitted:
                if self._raise_on_deny:
                    raise LimesPolicyDenied(err_out) from None
                return {"limes_denied": True, "verdict": err_out.verdict, "violation": err_out.violation}
            msg = (
                err_out.payload.get("error", "tool execution failed")
                if isinstance(err_out.payload, dict)
                else "tool execution failed"
            )
            raise RuntimeError(msg) from None

        after = self._guard.evaluate_response(self._target, raw_res, before.receipt, is_error=False)
        if not after.is_permitted:
            if self._raise_on_deny:
                raise LimesPolicyDenied(after)
            return {"limes_denied": True, "verdict": after.verdict, "violation": after.violation}
        return after.payload

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        if args and not kwargs:
            return self.invoke(args[0])
        return self.invoke(kwargs)

    async def _arun(self, *args: Any, **kwargs: Any) -> Any:
        if args and not kwargs:
            return await self.ainvoke(args[0])
        return await self.ainvoke(kwargs)


def guard_langchain_tools(
    guard: LimesGuard,
    tools: Iterable[Any],
    *,
    namespace: str | None = None,
    name_map: Mapping[str, str] | None = None,
    raise_on_deny: bool = True,
) -> list[GuardedLangChainTool]:
    """Wraps a sequence of LangChain / LangGraph tools with `guard`."""
    wrapped: list[GuardedLangChainTool] = []
    for tool in tools:
        raw_name = getattr(tool, "name", getattr(tool, "__name__", "unknown"))
        target = _resolve_target(str(raw_name), namespace, name_map)
        wrapped.append(
            GuardedLangChainTool(guard, tool, target, raise_on_deny=raise_on_deny)
        )
    return wrapped
