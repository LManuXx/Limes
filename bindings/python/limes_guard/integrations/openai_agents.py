"""Drop-in OpenAI Agents SDK (`FunctionTool`) adapter for LIMES.

Wraps `FunctionTool` instances exposing `.name` and `async def on_invoke_tool(ctx, args_json)`
without adding `openai-agents` as a hard dependency.
"""

from __future__ import annotations

import copy
import inspect
import json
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


def guard_openai_function_tools(
    guard: LimesGuard,
    tools: Iterable[Any],
    *,
    namespace: str | None = None,
    name_map: Mapping[str, str] | None = None,
    raise_on_deny: bool = True,
) -> list[Any]:
    """Returns shallow-copied OpenAI Agents `FunctionTool` objects guarded by LIMES."""
    guarded: list[Any] = []
    for tool in tools:
        cloned = copy.copy(tool)
        raw_name = str(getattr(cloned, "name", getattr(cloned, "__name__", "unknown")))
        target = _resolve_target(raw_name, namespace, name_map)
        orig_invoke = getattr(cloned, "on_invoke_tool", None)
        if orig_invoke is None:
            raise TypeError(
                f"Expected OpenAI Agents FunctionTool with 'on_invoke_tool', got {type(tool)!r}"
            )

        async def _wrapped_invoke(
            ctx: Any,
            args_json: str,
            *,
            _orig: Any = orig_invoke,
            _target: str = target,
        ) -> Any:
            try:
                parsed = json.loads(args_json) if isinstance(args_json, str) else args_json
                if not isinstance(parsed, dict):
                    parsed = {"input": parsed}
            except Exception:
                # Fail-closed on malformed JSON arguments:
                parsed = {"__malformed_json__": True}
                outcome = guard.evaluate_call("__limes_malformed_json__", parsed)
                if raise_on_deny:
                    raise LimesPolicyDenied(outcome)
                return json.dumps({"error": "malformed JSON tool arguments"})

            before = guard.evaluate_call(_target, parsed)
            if not before.is_permitted:
                if raise_on_deny:
                    if before.verdict == "REQUIRE_APPROVAL":
                        raise LimesApprovalRequired(before)
                    raise LimesPolicyDenied(before)
                return json.dumps(
                    {
                        "limes_denied": True,
                        "verdict": before.verdict,
                        "violation": before.violation,
                    }
                )

            hydrated = before.payload if isinstance(before.payload, dict) else parsed
            hydrated_json = json.dumps(hydrated)
            try:
                res = _orig(ctx, hydrated_json)
                if inspect.isawaitable(res):
                    res = await res
            except Exception as exc:
                err_out = guard.evaluate_response(
                    _target, {"error": str(exc)}, before.receipt, is_error=True
                )
                if not err_out.is_permitted:
                    if raise_on_deny:
                        raise LimesPolicyDenied(err_out) from None
                    return json.dumps(
                        {
                            "limes_denied": True,
                            "verdict": err_out.verdict,
                            "violation": err_out.violation,
                        }
                    )
                msg = (
                    err_out.payload.get("error", "tool execution failed")
                    if isinstance(err_out.payload, dict)
                    else "tool execution failed"
                )
                raise RuntimeError(msg) from None

            if isinstance(res, str):
                try:
                    decoded = json.loads(res)
                except Exception:
                    decoded = {"text": res}
                after = guard.evaluate_response(_target, decoded, before.receipt, is_error=False)
                if not after.is_permitted:
                    if raise_on_deny:
                        raise LimesPolicyDenied(after)
                    return json.dumps(
                        {
                            "limes_denied": True,
                            "verdict": after.verdict,
                            "violation": after.violation,
                        }
                    )
                if isinstance(decoded, dict) and set(decoded.keys()) == {"text"} and isinstance(
                    after.payload, dict
                ):
                    return str(after.payload.get("text", ""))
                return json.dumps(after.payload)

            after = guard.evaluate_response(_target, res, before.receipt, is_error=False)
            if not after.is_permitted:
                if raise_on_deny:
                    raise LimesPolicyDenied(after)
                return json.dumps(
                    {
                        "limes_denied": True,
                        "verdict": after.verdict,
                        "violation": after.violation,
                    }
                )
            return after.payload

        cloned.on_invoke_tool = _wrapped_invoke
        guarded.append(cloned)
    return guarded
