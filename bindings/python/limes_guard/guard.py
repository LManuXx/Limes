"""High-level Pythonic LIMES guard & tool decorator for agent frameworks."""

from __future__ import annotations

import functools
import inspect
import time
from dataclasses import dataclass
from typing import Any, Callable, TypeVar

from .native import NativeLimesBridge

F = TypeVar("F", bound=Callable[..., Any])


class LimesError(RuntimeError):
    """Base exception raised by the LIMES Python SDK."""


class LimesPolicyDenied(LimesError):
    """Raised fail-closed when a tool invocation is denied by LIMES."""

    def __init__(self, outcome: LimesOutcome) -> None:
        self.outcome = outcome
        msg = (
            outcome.violation.get("policy_message")
            if isinstance(outcome.violation, dict)
            else outcome.error or "denied by LIMES policy"
        )
        super().__init__(f"LIMES {outcome.verdict}: {msg}")


class LimesApprovalRequired(LimesPolicyDenied):
    """Raised when a tool invocation requires a signed human GrantToken."""


@dataclass
class LimesOutcome:
    """Structured decision returned by `evaluate_call` or `evaluate_response`."""

    ok: bool
    verdict: str
    triggered_rules: list[str]
    payload: Any
    receipt: dict[str, Any]
    violation: dict[str, Any] | None = None
    error: str | None = None

    @property
    def is_permitted(self) -> bool:
        return self.ok and self.verdict in ("ALLOW", "MASK")

    @classmethod
    def from_raw(cls, raw: dict[str, Any]) -> LimesOutcome:
        return cls(
            ok=bool(raw.get("ok", False)),
            verdict=str(raw.get("verdict", "DENY")),
            triggered_rules=list(raw.get("triggered_rules", [])),
            payload=raw.get("payload"),
            receipt=dict(raw.get("receipt") or {"reservations": []}),
            violation=raw.get("violation"),
            error=raw.get("error"),
        )


def _encode_target(target: str) -> dict[str, Any]:
    if "::" in target:
        ns, local = target.split("::", 1)
        name_val: Any = "Wildcard" if local == "*" else {"Exact": local}
        return {"namespace": ns, "name": name_val}
    return {"namespace": None, "name": {"Exact": target}}


class LimesGuard:
    """In-process deterministic LIMES reference monitor for Python AI agents."""

    def __init__(
        self,
        policy_source: str,
        *,
        session_id: str = "py-session-1",
        principal_id: str = "user:local",
        signing_key_hex: str | None = None,
        wal_path: str | None = None,
        library_path: str | None = None,
    ) -> None:
        self._bridge = NativeLimesBridge(library_path=library_path)
        self.session_id = session_id
        self.principal_id = principal_id
        self._sequence = 0
        self._closed = False

        cfg: dict[str, Any] = {"policy_source": policy_source}
        if signing_key_hex is not None:
            cfg["signing_key_hex"] = signing_key_hex
        if wal_path is not None:
            cfg["wal_path"] = wal_path

        created = self._bridge.create_engine(cfg)
        if not created.get("ok") or created.get("handle") is None:
            raise LimesError(created.get("error") or "failed to initialize LIMES engine")
        self._handle: int = int(created["handle"])
        self.verifying_key_hex: str = str(created.get("verifying_key_hex", ""))

    def _next_seq(self) -> int:
        self._sequence += 1
        return self._sequence

    def evaluate_call(
        self,
        target: str,
        arguments: dict[str, Any],
        *,
        kind: str = "tool",
        session_id: str | None = None,
        principal_id: str | None = None,
        sequence_no: int | None = None,
        timestamp_ms: int | None = None,
        trusted_text: str | None = None,
        host_grant: bool = False,
    ) -> LimesOutcome:
        if self._closed:
            return LimesOutcome(
                ok=False,
                verdict="DENY",
                triggered_rules=["EngineClosed"],
                payload=None,
                receipt={"reservations": []},
                error="LimesGuard is closed",
            )
        seq = self._next_seq() if sequence_no is None else sequence_no
        self.last_sequence = seq
        envelope = {
            "session_id": session_id or self.session_id,
            "principal_id": principal_id or self.principal_id,
            "sequence_no": seq,
            "timestamp_ms": int(time.time() * 1000) if timestamp_ms is None else timestamp_ms,
            "kind": kind,
            "target": _encode_target(target),
            "phase": "before_call",
            "payload": arguments,
            "is_error": False,
        }
        text = trusted_text if trusted_text is not None else getattr(self, "trusted_text", "")
        if isinstance(text, str) and text:
            envelope["trusted_text"] = text[:16384]
        if host_grant:
            envelope["host_grant"] = True
        return LimesOutcome.from_raw(self._bridge.evaluate_call(self._handle, envelope))

    def evaluate_response(
        self,
        target: str,
        payload: Any,
        receipt: dict[str, Any],
        *,
        kind: str = "tool",
        is_error: bool = False,
        session_id: str | None = None,
        principal_id: str | None = None,
        sequence_no: int | None = None,
        timestamp_ms: int | None = None,
    ) -> LimesOutcome:
        if self._closed:
            return LimesOutcome(
                ok=False,
                verdict="DENY",
                triggered_rules=["EngineClosed"],
                payload=None,
                receipt={"reservations": []},
                error="LimesGuard is closed",
            )
        seq = self._sequence if sequence_no is None else sequence_no
        req = {
            "envelope": {
                "session_id": session_id or self.session_id,
                "principal_id": principal_id or self.principal_id,
                "sequence_no": seq,
                "timestamp_ms": int(time.time() * 1000) if timestamp_ms is None else timestamp_ms,
                "kind": kind,
                "target": _encode_target(target),
                "phase": "after_call",
                "payload": payload,
                "is_error": is_error,
            },
            "receipt": receipt,
        }
        return LimesOutcome.from_raw(self._bridge.evaluate_response(self._handle, req))

    def fork_session(self, parent_session_id: str, child_session_id: str) -> dict[str, Any]:
        return self._bridge.fork_session(
            self._handle,
            {
                "parent_session_id": parent_session_id,
                "child_session_id": child_session_id,
            },
        )

    def endorse_session(
        self,
        *,
        session_id: str,
        sequence_no: int,
        target_integrity: str,
        signature_hex: str,
        reason: str,
        clear_compartments: int = 0,
        principal_id: str | None = None,
        timestamp_ms: int | None = None,
    ) -> dict[str, Any]:
        return self._bridge.endorse_session(
            self._handle,
            {
                "session_id": session_id,
                "principal_id": principal_id or self.principal_id,
                "sequence_no": sequence_no,
                "target_integrity": target_integrity,
                "clear_compartments": clear_compartments,
                "reason": reason,
                "timestamp_ms": int(time.time() * 1000) if timestamp_ms is None else timestamp_ms,
                "signature_hex": signature_hex,
            },
        )

    def audit_records(self) -> dict[str, Any]:
        return self._bridge.export_audit_records(self._handle)

    def tool(self, target: str) -> Callable[[F], F]:
        """Decorator protecting any Python tool function (LangGraph / OpenAI / Anthropic)."""

        def decorator(func: F) -> F:
            sig = inspect.signature(func)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                before = self.evaluate_call(target, dict(bound.arguments))
                if before.verdict == "REQUIRE_APPROVAL":
                    raise LimesApprovalRequired(before)
                if not before.is_permitted:
                    raise LimesPolicyDenied(before)

                hydrated_kwargs = (
                    before.payload if isinstance(before.payload, dict) else dict(bound.arguments)
                )
                try:
                    raw_result = func(**hydrated_kwargs)
                except Exception as exc:
                    err_after = self.evaluate_response(
                        target,
                        {"error": str(exc)},
                        before.receipt,
                        is_error=True,
                    )
                    if not err_after.is_permitted:
                        raise LimesPolicyDenied(err_after) from None
                    sanitized = (
                        err_after.payload.get("error", "tool execution failed")
                        if isinstance(err_after.payload, dict)
                        else "tool execution failed"
                    )
                    raise RuntimeError(sanitized) from None

                after = self.evaluate_response(target, raw_result, before.receipt, is_error=False)
                if not after.is_permitted:
                    raise LimesPolicyDenied(after)
                return after.payload

            return wrapper  # type: ignore[return-value]

        return decorator

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._bridge.destroy_engine(self._handle)

    def __enter__(self) -> LimesGuard:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
