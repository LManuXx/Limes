"""Safe ctypes binding to `liblimes_cabi` with leak-free memory management."""

from __future__ import annotations

import ctypes
import json
import os
import platform
from pathlib import Path
from typing import Any


def _default_library_names() -> list[str]:
    system = platform.system().lower()
    if system == "darwin":
        return ["liblimes_cabi.dylib"]
    if system == "windows":
        return ["limes_cabi.dll"]
    return ["liblimes_cabi.so"]


def discover_library_path(explicit_path: str | None = None) -> Path:
    """Locates the compiled `liblimes_cabi` shared library."""
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_path = os.environ.get("LIMES_CABI_LIB")
    if env_path:
        candidates.append(Path(env_path))

    repo_root = Path(__file__).resolve().parents[3]
    pkg_dir = Path(__file__).resolve().parent
    home_lib = Path.home() / ".limes" / "lib"
    for name in _default_library_names():
        candidates.append(pkg_dir / "_native" / name)
        candidates.append(pkg_dir / name)
        candidates.append(home_lib / name)
        candidates.append(repo_root / "target" / "release" / name)
        candidates.append(repo_root / "target" / "debug" / name)

    for cand in candidates:
        if cand.is_file():
            return cand

    searched = ", ".join(str(p) for p in candidates)
    raise RuntimeError(
        f"liblimes_cabi not found (build with `cargo build --release -p limes-cabi`). Searched: {searched}"
    )


class NativeLimesBridge:
    """Low-level leak-free wrapper around the `limes-cabi` C-ABI symbols."""

    def __init__(self, library_path: str | None = None) -> None:
        path = discover_library_path(library_path)
        self._lib = ctypes.CDLL(str(path))
        self._bind_signatures()

    def _bind_signatures(self) -> None:
        lib = self._lib
        lib.limes_create_engine.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.limes_create_engine.restype = ctypes.c_void_p

        for fn_name in (
            "limes_evaluate_call",
            "limes_evaluate_call_with_grant",
            "limes_evaluate_response",
            "limes_endorse_session",
            "limes_fork_session",
        ):
            fn = getattr(lib, fn_name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]
            fn.restype = ctypes.c_void_p

        lib.limes_export_audit_records.argtypes = [ctypes.c_uint64]
        lib.limes_export_audit_records.restype = ctypes.c_void_p

        lib.limes_destroy_engine.argtypes = [ctypes.c_uint64]
        lib.limes_destroy_engine.restype = ctypes.c_int32

        lib.limes_free_string.argtypes = [ctypes.c_void_p]
        lib.limes_free_string.restype = None

    def _consume_c_json(self, ptr: int | None) -> dict[str, Any]:
        if not ptr:
            return {"ok": False, "verdict": "DENY", "error": "null native pointer"}
        try:
            raw = ctypes.cast(ptr, ctypes.c_char_p).value
            if raw is None:
                return {"ok": False, "verdict": "DENY", "error": "empty native string"}
            return json.loads(raw.decode("utf-8"))
        finally:
            self._lib.limes_free_string(ptr)

    def create_engine(self, config: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(config).encode("utf-8")
        ptr = self._lib.limes_create_engine(encoded, len(encoded))
        return self._consume_c_json(ptr)

    def evaluate_call(self, handle: int, envelope: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(envelope).encode("utf-8")
        ptr = self._lib.limes_evaluate_call(handle, encoded, len(encoded))
        return self._consume_c_json(ptr)

    def evaluate_call_with_grant(
        self, handle: int, request: dict[str, Any]
    ) -> dict[str, Any]:
        encoded = json.dumps(request).encode("utf-8")
        ptr = self._lib.limes_evaluate_call_with_grant(handle, encoded, len(encoded))
        return self._consume_c_json(ptr)

    def evaluate_response(
        self, handle: int, request: dict[str, Any]
    ) -> dict[str, Any]:
        encoded = json.dumps(request).encode("utf-8")
        ptr = self._lib.limes_evaluate_response(handle, encoded, len(encoded))
        return self._consume_c_json(ptr)

    def endorse_session(
        self, handle: int, request: dict[str, Any]
    ) -> dict[str, Any]:
        encoded = json.dumps(request).encode("utf-8")
        ptr = self._lib.limes_endorse_session(handle, encoded, len(encoded))
        return self._consume_c_json(ptr)

    def fork_session(self, handle: int, request: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(request).encode("utf-8")
        ptr = self._lib.limes_fork_session(handle, encoded, len(encoded))
        return self._consume_c_json(ptr)

    def export_audit_records(self, handle: int) -> dict[str, Any]:
        ptr = self._lib.limes_export_audit_records(handle)
        return self._consume_c_json(ptr)

    def destroy_engine(self, handle: int) -> bool:
        return bool(self._lib.limes_destroy_engine(handle))
