"""Decompiler backend protocol and pluggable registry."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from rikune.core.models import (
    BinaryDiffResult,
    CfgResult,
    DecompileResult,
    FunctionInfo,
    XrefEntry,
)


@runtime_checkable
class DecompilerBackend(Protocol):
    """Unified contract implemented by all reverse-engineering backends (Rizin, Ghidra, etc.)."""

    name: str

    def is_available(self) -> bool: ...

    def list_functions(self, sample_path: Path, sample_sha256: str) -> list[FunctionInfo]: ...

    def decompile(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
        *,
        include_disasm: bool = False,
    ) -> DecompileResult: ...

    def disassemble_function(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> str: ...

    def xrefs(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> dict[str, list[XrefEntry]]: ...

    def cfg(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> CfgResult: ...

    def diff(
        self,
        sample_a_path: Path,
        sample_a_sha256: str,
        sample_b_path: Path,
        sample_b_sha256: str,
    ) -> BinaryDiffResult: ...


class BackendRegistry:
    """Ordered registry of decompiler backends with graceful capability discovery."""

    def __init__(self) -> None:
        self._backends: dict[str, DecompilerBackend] = {}

    def register(self, backend: DecompilerBackend) -> None:
        self._backends[backend.name] = backend

    def get(self, name: str | None = None) -> DecompilerBackend:
        if name and name != "auto":
            backend = self._backends.get(name)
            if backend is None:
                raise KeyError(f"Unknown backend '{name}'. Registered: {list(self._backends)}")
            if not backend.is_available():
                raise RuntimeError(f"Backend '{name}' is registered but not available on this host.")
            return backend

        for backend in self._backends.values():
            if backend.is_available():
                return backend
        raise RuntimeError(
            "No decompiler backend is available. Install 'rizin' or configure GHIDRA_HOME."
        )

    def status(self) -> dict[str, bool]:
        return {name: backend.is_available() for name, backend in self._backends.items()}
