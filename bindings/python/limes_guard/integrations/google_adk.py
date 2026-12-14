"""Google ADK (`before_tool_callback` / `after_tool_callback`) adapter for LIMES.

Follows Google ADK's callback contract:
- `before_tool_callback(tool, args, tool_context) -> dict | None`:
  Returning `None` lets ADK invoke the tool (with in-place hydrated `args`);
  returning a `dict` short-circuits tool execution and returns that dict to the LLM.
- `after_tool_callback(tool, args, tool_context, tool_response) -> dict | None`:
  Evaluates post-call IFC taint, vault masking, reverse Aho-Corasick echo scrubbing,
  and two-phase budget commit, returning the sanitized payload.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Callable, Mapping

from ..guard import LimesGuard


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


def _session_id_from_context(tool_context: Any, default_session: str) -> str:
    if tool_context is None:
        return default_session
    if hasattr(tool_context, "session_id") and tool_context.session_id:
        return str(tool_context.session_id)
    session = getattr(tool_context, "session", None)
    if session is not None and hasattr(session, "id") and session.id:
        return str(session.id)
    return default_session


class LimesAdkPlugin:
    """Stateful pair of Google ADK `before_tool_callback` and `after_tool_callback`."""

    def __init__(
        self,
        guard: LimesGuard,
        *,
        namespace: str | None = None,
        name_map: Mapping[str, str] | None = None,
    ) -> None:
        self._guard = guard
        self._namespace = namespace
        self._name_map = name_map
        self._inflight: dict[tuple[str, str], deque[dict[str, Any]]] = {}

    def before_tool_callback(
        self,
        tool: Any,
        args: dict[str, Any],
        tool_context: Any = None,
    ) -> dict[str, Any] | None:
        raw_name = str(getattr(tool, "name", getattr(tool, "__name__", "unknown")))
        target = _resolve_target(raw_name, self._namespace, self._name_map)
        sid = _session_id_from_context(tool_context, self._guard.session_id)

        before = self._guard.evaluate_call(target, dict(args), session_id=sid)
        if not before.is_permitted:
            msg = (
                before.violation.get("policy_message")
                if isinstance(before.violation, dict)
                else before.error or "denied by LIMES policy"
            )
            return {
                "limes_denied": True,
                "verdict": before.verdict,
                "error": f"LIMES {before.verdict}: {msg}",
                "violation": before.violation,
            }

        # Hydrate scalar vault tokens in-place so ADK passes real credentials to the tool:
        if isinstance(before.payload, dict):
            args.clear()
            args.update(before.payload)

        self._inflight.setdefault((sid, target), deque()).append(before.receipt)
        return None

    def after_tool_callback(
        self,
        tool: Any,
        args: dict[str, Any],
        tool_context: Any,
        tool_response: Any,
    ) -> Any:
        raw_name = str(getattr(tool, "name", getattr(tool, "__name__", "unknown")))
        target = _resolve_target(raw_name, self._namespace, self._name_map)
        sid = _session_id_from_context(tool_context, self._guard.session_id)
        queue = self._inflight.get((sid, target))
        receipt = queue.popleft() if queue else {"reservations": []}

        is_err = bool(isinstance(tool_response, dict) and tool_response.get("isError"))
        after = self._guard.evaluate_response(
            target,
            tool_response,
            receipt,
            is_error=is_err,
            session_id=sid,
        )
        if not after.is_permitted:
            msg = (
                after.violation.get("policy_message")
                if isinstance(after.violation, dict)
                else after.error or "denied by LIMES policy"
            )
            return {
                "limes_denied": True,
                "verdict": after.verdict,
                "error": f"LIMES {after.verdict}: {msg}",
                "violation": after.violation,
            }
        return after.payload


def limes_adk_callbacks(
    guard: LimesGuard,
    *,
    namespace: str | None = None,
    name_map: Mapping[str, str] | None = None,
) -> tuple[Callable[..., Any], Callable[..., Any]]:
    """Convenience helper returning `(before_tool_callback, after_tool_callback)`."""
    plugin = LimesAdkPlugin(guard, namespace=namespace, name_map=name_map)
    return plugin.before_tool_callback, plugin.after_tool_callback
